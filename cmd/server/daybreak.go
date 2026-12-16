package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed daybreak_scan.py
var daybreakScript string

//go:embed daybreak_cve.py
var daybreakCVEScript string

type securityFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
	Action   string `json:"action"`
}
type securityCheck struct {
	Name  string `json:"name"`
	State string `json:"state"`
}
type securityResult struct {
	CVE      *daybreakCVEScan  `json:"cve_scan,omitempty"`
	Host     string            `json:"host"`
	Address  string            `json:"address"`
	At       time.Time         `json:"at"`
	Findings []securityFinding `json:"findings"`
	Checks   []securityCheck   `json:"checks"`
	Error    string            `json:"error,omitempty"`
}
type daybreakPolicy struct {
	CVEEnabled    bool     `json:"cve_enabled"`
	Enabled       bool     `json:"enabled"`
	IntervalHours int      `json:"interval_hours"`
	Hosts         []string `json:"hosts"`
}
type daybreakDisk struct {
	InventoryRuns []daybreakInventoryRun      `json:"inventory_runs,omitempty"`
	Workflow      map[string]securityWorkflow `json:"workflow,omitempty"`
	Policy        daybreakPolicy              `json:"policy"`
	Results       map[string]securityResult   `json:"results"`
	History       []securityResult            `json:"history"`
}
type daybreakService struct {
	mu               sync.Mutex
	path             string
	disk             daybreakDisk
	store            *core.Store
	credentials      *sshCredentialStore
	activities       *agentActivityRegistry
	remote           liveDemoRemote
	running          bool
	host             string
	completed        int
	total            int
	cancel           context.CancelFunc
	persistenceError string
}

func openDaybreak(path string, store *core.Store, creds *sshCredentialStore, activities *agentActivityRegistry) (*daybreakService, error) {
	d := &daybreakService{path: path, store: store, credentials: creds, activities: activities, remote: runLiveDemoRemote, disk: daybreakDisk{Policy: daybreakPolicy{IntervalHours: 24, Hosts: []string{}}, Results: map[string]securityResult{}, History: []securityResult{}}}
	b, e := os.ReadFile(path)
	if e == nil {
		e = json.Unmarshal(b, &d.disk)
	}
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	if d.disk.Results == nil {
		d.disk.Results = map[string]securityResult{}
	}
	if d.disk.Policy.IntervalHours == 0 {
		d.disk.Policy.IntervalHours = 24
	}
	if d.disk.Policy.IntervalHours < 1 || d.disk.Policy.IntervalHours > 168 {
		return nil, errors.New("invalid Daybreak interval")
	}
	for _, r := range d.disk.Results {
		d.reconcileFindingsLocked(r)
	}
	if d.interruptInventoryRuns() {
		if err := d.saveLocked(); err != nil {
			d.persistenceError = "중단된 인벤토리 검사 상태를 저장하지 못했습니다."
		}
	}
	return d, nil
}
func (d *daybreakService) saveLocked() error {
	b, e := json.Marshal(d.disk)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(d.path), 0700); e != nil {
		return e
	}
	if e = os.WriteFile(d.path+".tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename(d.path+".tmp", d.path)
}
func (d *daybreakService) snapshot(history bool) map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows := []securityResult{}
	registered := map[string]bool{}
	scope := map[string]string{}
	allowed := map[string]bool{}
	for _, host := range d.disk.Policy.Hosts {
		allowed[host] = true
	}
	for _, n := range d.store.Nodes() {
		if n.Registered {
			registered[n.Host] = true
			if n.Address != "" && (len(allowed) == 0 || allowed[n.Host]) {
				scope[n.Host] = n.Address
			}
		}
	}
	var next *time.Time
	for h, r := range d.disk.Results {
		if !registered[h] {
			continue
		}
		copy := r
		if r.CVE != nil {
			cve := *r.CVE
			cve.Vulnerabilities = nil
			copy.CVE = &cve
		}
		copy.Findings = append([]securityFinding{}, r.Findings...)
		for i := range copy.Findings {
			copy.Findings[i].Evidence = ""
			copy.Findings[i].Action = ""
		}
		rows = append(rows, copy)
		at := r.At.Add(time.Duration(d.disk.Policy.IntervalHours) * time.Hour)
		if next == nil || at.Before(*next) {
			v := at
			next = &v
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Host < rows[j].Host })
	out := map[string]any{"policy": d.disk.Policy, "running": d.running, "host": d.host, "completed": d.completed, "total": d.total, "results": rows, "scope": scope, "next_scan": next, "persistence_error": d.persistenceError, "read_only": true}
	if history {
		items := append([]securityResult{}, d.disk.History...)
		for i := range items {
			if items[i].CVE != nil {
				c := *items[i].CVE
				c.Vulnerabilities = nil
				items[i].CVE = &c
			}
		}
		out["history"] = items
	}
	return out
}
func (d *daybreakService) targets(force bool) []core.NodeStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.disk.Policy.Enabled {
		return nil
	}
	allowed := map[string]bool{}
	for _, h := range d.disk.Policy.Hosts {
		allowed[h] = true
	}
	nodes := []core.NodeStatus{}
	for _, n := range d.store.Nodes() {
		if !n.Registered || n.Address == "" || len(allowed) > 0 && !allowed[n.Host] {
			continue
		}
		r, ok := d.disk.Results[n.Host]
		cveDue := d.disk.Policy.CVEEnabled && (r.CVE == nil || r.CVE.State == "disabled")
		if force || !ok || cveDue || r.Address != n.Address || time.Since(r.At) >= time.Duration(d.disk.Policy.IntervalHours)*time.Hour {
			nodes = append(nodes, n)
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Host < nodes[j].Host })
	return nodes
}
func (d *daybreakService) start(force bool) bool {
	nodes := d.targets(force)
	d.mu.Lock()
	if d.running || !d.disk.Policy.Enabled || len(nodes) == 0 {
		d.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.running = true
	d.completed = 0
	d.total = len(nodes)
	d.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			d.mu.Lock()
			d.running = false
			d.host = ""
			d.cancel = nil
			d.mu.Unlock()
		}()
		for _, n := range nodes {
			if ctx.Err() != nil {
				return
			}
			d.mu.Lock()
			d.host = n.Host
			d.mu.Unlock()
			r := d.scan(ctx, n)
			if ctx.Err() != nil {
				return
			}
			d.record(r)
			d.mu.Lock()
			d.completed++
			d.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	return true
}

type daybreakScanAdmission struct {
	id    string
	slots chan struct{}
	ready func(sshCredential) error
}

func (d *daybreakService) scan(parent context.Context, n core.NodeStatus) securityResult {
	d.mu.Lock()
	cveEnabled := d.disk.Policy.CVEEnabled
	d.mu.Unlock()
	return d.scanNode(parent, n, cveEnabled, daybreakScanAdmission{})
}

func (d *daybreakService) scanNode(parent context.Context, n core.NodeStatus, cveEnabled bool, admission daybreakScanAdmission) securityResult {
	r := securityResult{Host: n.Host, Address: n.Address, At: time.Now().UTC(), Findings: []securityFinding{}, Checks: []securityCheck{}}
	timeout := 45 * time.Second
	if cveEnabled {
		timeout = 210 * time.Second
	}
	cred := d.credentials.get(n.Host)
	ctx := parent
	if admission.slots == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, timeout)
		defer cancel()
	}
	target := fmt.Sprintf("%s:%d", n.Address, cred.port())
	var release func()
	var e error
	if admission.slots == nil {
		release, e = d.store.AcquireNodeWork(ctx, n.Host, target, "daybreak-security")
	} else {
		release, e = d.store.AcquireLimitedNodeWork(ctx, core.NodeWorkRequest{Host: n.Host, Target: target, Kind: "daybreak-security", JobID: admission.id}, admission.slots)
	}
	if e != nil {
		r.Error = "노드 작업 대기 실패"
		return r
	}
	defer release()
	if admission.slots != nil {
		if err := ctx.Err(); err != nil {
			r.Error = "보안 검사가 중단되었습니다."
			return r
		}
		if err := admission.ready(cred); err != nil {
			r.Error = err.Error()
			return r
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, timeout)
		defer cancel()
	}
	finish := d.activities.begin("daybreak", "ssh", "읽기 전용 보안 검사", d.activities.targets([]string{n.Host}))
	defer func() {
		var e error
		if r.Error != "" {
			e = errors.New(r.Error)
		}
		finish(e)
	}()
	// The only remote payload is the embedded fixed inspection script; never use user commands.
	flag := "False"
	if cveEnabled {
		flag = "True"
	}
	script := daybreakCVEScript + "\nDAYBREAK_CVE_ENABLED=" + flag + "\n" + daybreakScript
	args := []string{"python3", "-c", "'" + strings.ReplaceAll(script, "'", "'\"'\"'") + "'"}
	// Reuse the existing SSH sudo stdin channel; never put a stored password in the script.
	if cred.SudoPassword != "" {
		args = append([]string{"sudo", "-n"}, args...)
	}
	output, e := d.remote(ctx, n.Address, cred, args...)
	if e != nil {
		r.Error = "SSH 보안 검사 실패 · 접속 정보·권한·python3 확인 필요"
		return r
	}
	if len(output) > 1024*1024 || json.Unmarshal(output, &r) != nil {
		r.Error = "보안 검사 결과 해석 실패"
		r.Findings = nil
		r.Checks = []securityCheck{{Name: "보안 검사 결과", State: "unknown"}}
		r.CVE = &daybreakCVEScan{State: "error", Reason: "보안 검사 결과를 해석할 수 없습니다"}
	}
	if cveEnabled && r.CVE == nil {
		r.CVE = &daybreakCVEScan{State: "error", Reason: "CVE 검사 결과가 없습니다"}
		r.Checks = append(r.Checks, securityCheck{Name: "설치 패키지 CVE", State: "unknown"})
	}
	r.Host = n.Host
	r.Address = n.Address
	r.At = time.Now().UTC()
	return r
}
func securitySignature(r securityResult) string {
	keys := []string{}
	for _, f := range r.Findings {
		keys = append(keys, f.Code+":"+f.Severity+":"+f.Evidence)
	}
	sort.Strings(keys)
	if r.CVE != nil {
		// A daily DB refresh alone is not a new vulnerability notification.
		b, _ := json.Marshal(struct {
			State  string
			Total  int
			Counts map[string]int
			Rows   []daybreakCVE
		}{r.CVE.State, r.CVE.Total, r.CVE.BySeverity, r.CVE.Vulnerabilities})
		keys = append(keys, string(b))
	}
	return strings.Join(keys, ",") + "|" + r.Error
}
func (d *daybreakService) record(r securityResult) error {
	d.mu.Lock()
	d.reconcileFindingsLocked(r)
	old, exists := d.disk.Results[r.Host]
	d.disk.Results[r.Host] = r
	d.disk.History = append(d.disk.History, r)
	if len(d.disk.History) > 100 {
		d.disk.History = d.disk.History[len(d.disk.History)-100:]
	}
	e := d.saveLocked()
	d.persistenceError = ""
	if e != nil {
		d.persistenceError = "보안 검사 기록 저장 실패"
	}
	d.mu.Unlock()
	firstCVEChange := r.CVE != nil && r.CVE.State != "disabled" && (r.CVE.Total > 0 || r.CVE.State != "complete")
	if (!exists && (len(r.Findings) > 0 || firstCVEChange)) || exists && securitySignature(old) != securitySignature(r) || !exists && r.Error != "" {
		d.store.AddAgentMessage(core.AgentMessage{Role: "daybreak", AgentName: "Daybreak 보안 에이전트", Host: r.Host, Source: "security", Text: daybreakAlert(r, old, exists)})
	}
	return e
}
func (d *daybreakService) evidence(question string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "\nDaybreak 읽기 전용 보안 검사 (전체 %d대, 켜짐=%t; 보안 점검 결과를 서비스 장애와 구분):\n", len(d.disk.Results), d.disk.Policy.Enabled)
	hosts := []string{}
	for h := range d.disk.Results {
		hosts = append(hosts, h)
	}
	matchedHosts := []string{}
	for _, h := range hosts {
		if contextHostMention(question, h) {
			matchedHosts = append(matchedHosts, h)
		}
	}
	if len(matchedHosts) > 0 {
		hosts = matchedHosts
		fmt.Fprintln(&b, "선택 노드의 결과만 아래에 제공합니다. 전체 집계를 선택 노드의 결과와 혼동하지 마세요.")
	}
	high := 0
	for _, r := range d.disk.Results {
		for _, f := range r.Findings {
			if f.Severity == "high" {
				high++
			}
		}
	}
	fmt.Fprintf(&b, "전체 높은 위험 %d건. 아래는 질문 관련·위험 우선 최대 8대 발췌입니다.\n", high)
	risk := func(h string) int {
		v := 0
		for _, f := range d.disk.Results[h].Findings {
			if f.Severity == "high" {
				v += 10
			} else {
				v++
			}
		}
		return v
	}
	sort.Slice(hosts, func(i, j int) bool {
		if risk(hosts[i]) != risk(hosts[j]) {
			return risk(hosts[i]) > risk(hosts[j])
		}
		return hosts[i] < hosts[j]
	})
	count := 0
	for pass := 0; pass < 2; pass++ {
		for _, h := range hosts {
			r := d.disk.Results[h]
			match := contextHostMention(question, h)
			if (pass == 0) != match || count >= 8 {
				continue
			}
			fmt.Fprintf(&b, "- %s 검사=%s 설정 발견사항=%d건 오류=%s. 설정 위험은 high/medium, CVE 심각도는 공급자 DB의 CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN이며 임의 점수는 없습니다.\n", h, r.At.Format(time.RFC3339), len(r.Findings), r.Error)
			limited := []string{}
			for _, c := range r.Checks {
				if c.State == "unknown" {
					limited = append(limited, c.Name)
				}
			}
			fmt.Fprintf(&b, "  확인 제한 항목=%s (도구·권한·캐시 제한; 다른 미확인 항목을 추측하지 마세요)\n", strings.Join(limited, ", "))
			if r.CVE != nil {
				fmt.Fprintf(&b, "  Daybreak의 설치 패키지 CVE 상태는 Trivy 검사 결과입니다. DB 조회 오류는 설치 여부나 취약점 없음의 근거가 아닙니다. OpenSCAP은 별도 정책 검사 도구입니다. 설치 패키지 CVE 상태=%s 패키지=%d건 CVE=%d건 DB=%s 제한=%s\n", r.CVE.State, r.CVE.PackageCount, r.CVE.Total, r.CVE.DBUpdatedAt, r.CVE.Reason)
				for i, v := range r.CVE.Vulnerabilities {
					if i >= 4 {
						break
					}
					fmt.Fprintf(&b, "  %s %s 패키지=%s 설치=%s 수정=%s (빈 수정 버전은 정보 없음)\n", v.CVE, v.Severity, v.Package, v.InstalledVersion, v.FixedVersion)
				}
			}
			for i, f := range r.Findings {
				if i >= 4 {
					break
				}
				fmt.Fprintf(&b, "  %s %s 근거=%s 권장=%s\n", f.Severity, f.Title, truncateContext(f.Evidence, 180), truncateContext(f.Action, 120))
			}
			count++
		}
	}
	return b.String()
}
func (d *daybreakService) register(mux *http.ServeMux) {
	d.registerWorkflow(mux)
	mux.HandleFunc("GET /api/daybreak/results/{host}", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		v, ok := d.disk.Results[r.PathValue("host")]
		d.mu.Unlock()
		if !ok {
			http.Error(w, "검사 기록 없음", 404)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("GET /api/daybreak", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, d.snapshot(r.URL.Query().Get("history") == "1"))
	})
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		p, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || p.Role != "admin" {
			http.Error(w, "관리자만 Daybreak 설정·검사를 실행할 수 있습니다", 403)
			return false
		}
		return true
	}
	mux.HandleFunc("PUT /api/daybreak/policy", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var p daybreakPolicy
		if !decode(w, r, &p) {
			return
		}
		if p.IntervalHours < 1 || p.IntervalHours > 168 || len(p.Hosts) > 1000 {
			http.Error(w, "검사 주기는 1~168시간입니다", 400)
			return
		}
		valid := map[string]bool{}
		for _, n := range d.store.Nodes() {
			if n.Registered {
				valid[n.Host] = true
			}
		}
		for _, h := range p.Hosts {
			if !valid[h] {
				http.Error(w, "등록된 노드만 선택하세요", 400)
				return
			}
		}
		d.mu.Lock()
		old := d.disk.Policy
		d.disk.Policy = p
		if e := d.saveLocked(); e != nil {
			d.disk.Policy = old
			d.mu.Unlock()
			http.Error(w, "설정 저장 실패", 500)
			return
		}
		if !p.Enabled && d.cancel != nil {
			d.cancel()
		}
		d.mu.Unlock()
		if p.Enabled {
			d.start(false)
		}
		respond(w, 200, d.snapshot(false))
	})
	mux.HandleFunc("POST /api/daybreak/run", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if !d.start(true) {
			http.Error(w, "Daybreak가 꺼져 있거나 검사 중이거나 대상 노드가 없습니다", 409)
			return
		}
		respond(w, 202, d.snapshot(false))
	})
	go func() {
		d.start(false)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			d.start(false)
		}
	}()
}
