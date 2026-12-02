package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

const daybreakInventoryParallel = 3
const daybreakInventoryHistory = 20

type daybreakInventoryNode struct {
	ID       string    `json:"node_id"`
	Host     string    `json:"host"`
	State    string    `json:"state"`
	Reason   string    `json:"reason,omitempty"`
	CVEState string    `json:"cve_state,omitempty"`
	CVETotal int       `json:"cve_total"`
	At       time.Time `json:"at"`
}

type daybreakInventoryRun struct {
	ID          string                  `json:"id"`
	InventoryID string                  `json:"inventory_id"`
	Name        string                  `json:"name"`
	RetryOf     string                  `json:"retry_of,omitempty"`
	State       string                  `json:"state"`
	StartedAt   time.Time               `json:"started_at"`
	Nodes       []daybreakInventoryNode `json:"nodes"`
}

func (d *daybreakService) interruptInventoryRuns() bool {
	changed := false
	for i := range d.disk.InventoryRuns {
		run := &d.disk.InventoryRuns[i]
		if run.State != "running" {
			continue
		}
		changed = true
		run.State = "interrupted"
		for j := range run.Nodes {
			if node := &run.Nodes[j]; node.State == "queued" || node.State == "scanning" {
				node.State, node.Reason = "interrupted", "서버 재시작으로 검사를 완료하지 못했습니다."
			}
		}
	}
	return changed
}

func (s *museumService) daybreakInventory(id string) (museumInventory, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.data.Inventories {
		if v.ID == id {
			return v, true
		}
	}
	return museumInventory{}, false
}

func daybreakAllowed(p daybreakPolicy, host string) bool {
	if len(p.Hosts) == 0 {
		return true
	}
	for _, allowed := range p.Hosts {
		if allowed == host {
			return true
		}
	}
	return false
}

func (d *daybreakService) inventoryNodes(v museumInventory, policy daybreakPolicy) ([]daybreakInventoryNode, map[string]core.NodeStatus) {
	registered := make(map[string]core.NodeStatus)
	for _, node := range d.store.Nodes() {
		if node.Registered {
			registered[node.NodeID] = node
		}
	}
	rows := make([]daybreakInventoryNode, 0, len(v.NodeIDs))
	targets := make(map[string]core.NodeStatus)
	for _, id := range v.NodeIDs {
		n, ok := registered[id]
		row := daybreakInventoryNode{ID: id, Host: n.Host, State: "queued"}
		switch {
		case !ok:
			row.Host, row.State, row.Reason = id, "skipped", "등록되지 않은 노드입니다."
		case n.Address == "":
			row.State, row.Reason = "skipped", "등록된 IP/DNS 주소가 없습니다."
		case !daybreakAllowed(policy, n.Host):
			row.State, row.Reason = "skipped", "Daybreak 정책의 허용 범위 밖입니다."
		default:
			targets[id] = n
		}
		rows = append(rows, row)
	}
	return rows, targets
}

func (d *daybreakService) launchInventoryRun(parent context.Context, inv museumInventory, ids []string, retry string) (daybreakInventoryRun, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	policy := d.disk.Policy
	if !policy.Enabled || !policy.CVEEnabled {
		return daybreakInventoryRun{}, errors.New("Daybreak와 설치 패키지 CVE 검사를 먼저 활성화하세요.")
	}
	if d.running {
		return daybreakInventoryRun{}, errors.New("다른 Daybreak 검사가 진행 중입니다.")
	}
	rows, targets := d.inventoryNodes(inv, policy)
	if ids != nil {
		selected := make(map[string]bool, len(ids))
		for _, id := range ids {
			selected[id] = true
		}
		filtered := []daybreakInventoryNode{}
		for _, row := range rows {
			if selected[row.ID] {
				filtered = append(filtered, row)
				delete(selected, row.ID)
			}
		}
		if retry == "" && (len(selected) != 0 || len(filtered) != len(ids)) {
			return daybreakInventoryRun{}, errors.New("현재 인벤토리에 속한 노드를 한 번씩 선택하세요.")
		}
		if retry != "" {
			for _, id := range ids {
				if selected[id] {
					filtered = append(filtered, daybreakInventoryNode{ID: id, Host: id, State: "skipped", Reason: "현재 인벤토리에서 제외된 노드입니다."})
					delete(selected, id)
				}
			}
		}
		rows = filtered
	}
	total := 0
	for _, row := range rows {
		if row.State == "queued" {
			total++
		}
	}
	if total == 0 {
		return daybreakInventoryRun{}, errors.New("선택 범위에 검사 가능한 노드가 없습니다.")
	}
	run := daybreakInventoryRun{ID: museumID(), InventoryID: inv.ID, Name: inv.Name, RetryOf: retry, State: "running", StartedAt: time.Now().UTC(), Nodes: rows}
	old := d.disk.InventoryRuns
	d.disk.InventoryRuns = append([]daybreakInventoryRun{run}, old...)
	if len(d.disk.InventoryRuns) > daybreakInventoryHistory {
		d.disk.InventoryRuns = d.disk.InventoryRuns[:daybreakInventoryHistory]
	}
	if err := d.saveLocked(); err != nil {
		d.disk.InventoryRuns = old
		return daybreakInventoryRun{}, errors.New("검사 작업을 저장하지 못했습니다.")
	}
	ctx, cancel := context.WithCancel(parent)
	d.running, d.cancel, d.completed, d.total = true, cancel, 0, total
	d.host = ""
	started := run
	started.Nodes = append([]daybreakInventoryNode(nil), run.Nodes...)
	go d.executeInventoryRun(ctx, cancel, started, targets)
	return started, nil
}

func (d *daybreakService) executeInventoryRun(ctx context.Context, cancel context.CancelFunc, run daybreakInventoryRun, targets map[string]core.NodeStatus) {
	defer cancel()
	slots := make(chan struct{}, daybreakInventoryParallel)
	var wg sync.WaitGroup
	for index, row := range run.Nodes {
		n, eligible := targets[row.ID]
		if row.State != "queued" || !eligible {
			continue
		}
		wg.Add(1)
		go func(index int, row daybreakInventoryNode, n core.NodeStatus) {
			defer wg.Done()
			started := false
			r := d.scanNode(ctx, n, true, daybreakScanAdmission{id: run.ID + "/" + row.ID, slots: slots, ready: func(credential sshCredential) error {
				d.mu.Lock()
				defer d.mu.Unlock()
				policy := d.disk.Policy
				if !policy.Enabled || !policy.CVEEnabled || !daybreakAllowed(policy, n.Host) {
					return errors.New("대기 중 Daybreak 허용 정책이 바뀌었습니다.")
				}
				for _, live := range d.store.Nodes() {
					if live.Registered && live.NodeID == n.NodeID && live.Host == n.Host && live.Address == n.Address && d.credentials.get(n.Host) == credential {
						started = true
						d.disk.InventoryRuns[0].Nodes[index].State = "scanning"
						return nil
					}
				}
				return errors.New("대기 중 노드 주소·SSH 설정 또는 등록 상태가 바뀌었습니다.")
			}})
			row.At, row.State = time.Now().UTC(), "completed"
			switch {
			case ctx.Err() != nil:
				row.State, row.Reason = "interrupted", "검사가 중단되었습니다."
			case r.Error != "":
				row.State, row.Reason = "failed", r.Error
			case r.CVE == nil:
				row.State, row.Reason = "failed", "CVE 결과가 없습니다."
			case r.CVE.State != "complete":
				row.State, row.Reason = "failed", r.CVE.Reason
			}
			if r.CVE != nil {
				row.CVEState, row.CVETotal = r.CVE.State, r.CVE.Total
			}
			if started && ctx.Err() == nil {
				row.At = r.At
				if err := d.record(r); err != nil {
					row.State, row.Reason = "failed", "검사 결과를 저장하지 못했습니다."
				}
			}
			d.mu.Lock()
			d.disk.InventoryRuns[0].Nodes[index] = row
			d.completed++
			d.saveInventoryProgressLocked()
			d.mu.Unlock()
		}(index, row, n)
	}
	wg.Wait()
	d.mu.Lock()
	defer d.mu.Unlock()
	state := "completed"
	if ctx.Err() != nil {
		state = "interrupted"
	}
	d.disk.InventoryRuns[0].State = state
	d.running, d.cancel = false, nil
	d.saveInventoryProgressLocked()
}

func (d *daybreakService) saveInventoryProgressLocked() {
	if err := d.saveLocked(); err != nil {
		d.persistenceError = "인벤토리 검사 진행 상태를 저장하지 못했습니다."
	}
}

func (d *daybreakService) inventoryRunStatus(id string) (daybreakInventoryRun, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, run := range d.disk.InventoryRuns {
		if run.ID == id {
			run.Nodes = append([]daybreakInventoryNode(nil), run.Nodes...)
			if run.State != "running" {
				return run, true
			}
			blocked := map[string]bool{}
			for _, work := range d.store.NodeWorkStatus() {
				if work.Kind != "" {
					for _, waiter := range work.Waiters {
						blocked[waiter.JobID] = true
					}
				}
			}
			for i, row := range run.Nodes {
				if row.State == "queued" && blocked[run.ID+"/"+row.ID] {
					run.Nodes[i].State = "waiting"
				}
			}
			return run, true
		}
	}
	return daybreakInventoryRun{}, false
}

func (d *daybreakService) registerInventoryRuns(mux *http.ServeMux, museum *museumService, ctx context.Context) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		if actor.Role == "admin" {
			return true
		}
		http.Error(w, "관리자만 Daybreak 검사를 실행할 수 있습니다.", http.StatusForbidden)
		return false
	}
	const base = "/api/daybreak/inventory-runs"
	mux.HandleFunc("GET "+base, func(w http.ResponseWriter, r *http.Request) {
		v, ok := museum.daybreakInventory(r.URL.Query().Get("inventory_id"))
		if !ok {
			http.Error(w, "인벤토리를 찾을 수 없습니다.", 404)
			return
		}
		d.mu.Lock()
		policy, running := d.disk.Policy, d.running
		latest := ""
		for _, run := range d.disk.InventoryRuns {
			if run.InventoryID == v.ID {
				latest = run.ID
				break
			}
		}
		d.mu.Unlock()
		rows, _ := d.inventoryNodes(v, policy)
		respond(w, 200, map[string]any{"nodes": rows, "latest_run": latest, "running": running, "enabled": policy.Enabled && policy.CVEEnabled, "parallel": daybreakInventoryParallel})
	})
	mux.HandleFunc("GET "+base+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		run, ok := d.inventoryRunStatus(r.PathValue("id"))
		if !ok {
			http.Error(w, "인벤토리 검사 기록을 찾을 수 없습니다.", 404)
			return
		}
		respond(w, 200, run)
	})
	launch := func(w http.ResponseWriter, invID string, ids []string, retry string) {
		v, ok := museum.daybreakInventory(invID)
		if !ok {
			http.Error(w, "인벤토리를 찾을 수 없습니다.", 404)
			return
		}
		run, err := d.launchInventoryRun(ctx, v, ids, retry)
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 202, run)
	}
	mux.HandleFunc("POST "+base, func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var in struct {
			InventoryID string   `json:"inventory_id"`
			NodeIDs     []string `json:"node_ids"`
		}
		if decode(w, r, &in) {
			launch(w, in.InventoryID, in.NodeIDs, "")
		}
	})
	mux.HandleFunc("POST "+base+"/{id}/retry", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		previous, ok := d.inventoryRunStatus(r.PathValue("id"))
		if !ok {
			http.Error(w, "인벤토리 검사 기록을 찾을 수 없습니다.", 404)
			return
		}
		ids := []string{}
		for _, row := range previous.Nodes {
			if row.State == "failed" || row.State == "interrupted" {
				ids = append(ids, row.ID)
			}
		}
		if previous.State == "running" || len(ids) == 0 {
			http.Error(w, "재검사할 실패 노드가 없습니다.", 409)
			return
		}
		launch(w, previous.InventoryID, ids, previous.ID)
	})
}
