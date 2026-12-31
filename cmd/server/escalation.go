package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kiki-incident-ai/internal/core"
)

type handoffStatus struct {
	revision string
	Items    []escalationView `json:"-"` // Only disclose through the separately authorized assignment list.
	Mode     string           `json:"mode"`
	Email    bool             `json:"email"`
	Webhook  bool             `json:"webhook"`
	Wait     int              `json:"wait"`
	Unrouted int              `json:"unrouted"`
	Waiting  int              `json:"waiting"`
	Due      int              `json:"due"`
	Accepted int              `json:"accepted"`
	Retry    int              `json:"retry"`
	Unknown  int              `json:"unknown"`
	Failed   int              `json:"failed"`
	Checked  *time.Time       `json:"checked,omitempty"`
}
type handoffRecord struct {
	Step              int `json:",omitempty"`
	Received          time.Time
	Actor             string `json:",omitempty"`
	State             string
	Since, Last, Next time.Time
	Attempts          int
}
type handoffRound struct {
	revision string
	rows     map[string]recoveryReview
	policy   string
}
type handoffService struct {
	stopping  atomic.Bool
	revision  string
	work      sync.Mutex
	cfg       handoffConfig
	path      string
	transport http.RoundTripper
	rounds    chan handoffRound
	// Only the single worker owns the ledger. Do not store addresses or payloads.
	records map[string]handoffRecord
	mu      sync.RWMutex
	view    handoffStatus
}

func (h *handoffService) status() handoffStatus {
	if h == nil {
		return handoffStatus{Mode: "off"}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.view
}
func (h *handoffService) setStatus(s handoffStatus) {
	h.mu.Lock()
	h.view = s
	h.mu.Unlock()
}
func (h *handoffService) initial() handoffStatus {
	s := handoffStatus{revision: h.revision, Mode: "preview", Wait: h.cfg.WaitMinutes}
	if h.cfg.Send {
		s.Mode = "on"
	}
	for _, r := range h.cfg.Routes {
		for _, r := range r.levels() {
			s.Email = s.Email || r.Email != ""
			s.Webhook = s.Webhook || r.Webhook != ""
		}
	}
	return s
}
func openHandoff(configPath, dataPath string) *handoffService {
	if configPath == "" {
		return nil
	}
	cfg, ok := readHandoffConfig(configPath)
	h := &handoffService{cfg: cfg, path: dataPath + ".handoff.json", records: map[string]handoffRecord{}}
	if !ok {
		log.Print("담당자 알림 중지 · 설정 파일 내용과 권한 확인 필요")
		h.view.Mode = "config_error"
		return h
	}
	if cfg.Send {
		raw, err := os.ReadFile(h.path)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || json.Unmarshal(raw, &h.records) != nil || h.records == nil) {
			log.Print("담당자 알림 중지 · 전송 기록 확인 필요")
			h.view.Mode = "storage_error"
			return h
		}
	}
	h.view = h.initial()
	h.rounds = make(chan handoffRound, 1)
	return h
}

func (h *handoffService) start(ctx context.Context, c *conversationCoordinator) {
	if h == nil || h.rounds == nil {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-h.rounds:
				if !h.process(ctx, c, r, time.Now().UTC()) {
					log.Print("담당자 알림 중지 · 전송 기록 저장 실패")
					if h.path != "" && strings.HasSuffix(h.path, ".handoff-web.json") {
						h.work.Lock()
						if h.revision == r.revision {
							h.setStatus(handoffStatus{Mode: "storage_error", revision: h.revision})
						}
						h.work.Unlock()
						continue
					}
					h.setStatus(handoffStatus{Mode: "storage_error"})
					return
				}
			}
		}
	}()
}

// A slow relay cannot stall the recovery loop. Only the latest full round matters.
func (h *handoffService) offer(s *recoverySweep, p automationConfig) {
	if h == nil || h.rounds == nil || p.Mode != "autonomous" {
		return
	}
	v := h.status()
	if v.Mode != "on" && v.Mode != "preview" {
		return
	}
	r := handoffRound{revision: v.revision, rows: s.snapshot().Rows, policy: p.PolicyVersion}
	select {
	case <-h.rounds:
	default:
	}
	select {
	case h.rounds <- r:
	default:
	}
}

var handoffField = regexp.MustCompile(`^[a-zA-Z0-9_.:@-]{1,128}$`)

func handoffLabel(s string) string {
	if !handoffField.MatchString(s) {
		return "상세 화면 참조"
	}
	return s
}

func handoffReason(d autopilotDecision, row recoveryReview, i core.Incident) string {
	if row.Owner != i.ID || row.At.IsZero() || i.LastSeen.After(row.At) || d.Scope != "current" || d.LastSeen != i.LastSeen ||
		i.Status == "resolved" || i.VerifiedAt != nil || i.Environment == "validation" || i.Resource != nil || i.SecurityRule != nil || i.ClusterProvider != "" ||
		i.Demo || i.EvidenceLiveDemo || i.Unit == "kiki-demo-fault-agent.service" || strings.HasPrefix(i.Host, "demo-") {
		return ""
	}
	for _, e := range i.Evidence {
		if e.Source == "demo-live" {
			return ""
		}
	}
	switch row.Stage {
	case "hold", "alternative", "review", "observed", "assessed":
	default:
		return ""
	}
	switch d.State {
	case "failed":
		return "실행 또는 복구 검증 실패 · 작업 이력과 실제 상태 확인"
	case "blocked", "unsupported":
	case "needs_analysis":
		if row.Stage != "hold" && row.Stage != "alternative" {
			return ""
		}
	default:
		return ""
	}
	if row.Stage == "alternative" {
		return "대체 복구안 검토 및 승인 필요"
	}
	switch d.ReasonCode {
	case "approval_required":
		return "자동 실행 보류 · 복구안과 승인 범위 확인"
	case "storage_pressure":
		return "저장 공간 부족 · 여유 공간 확인"
	case "node_access":
		return "노드 접근 차단 · SSH와 권한 확인"
	case "unsupported_target":
		return "자동 복구 미지원 · 서비스 영향 확인"
	case "evidence_refresh":
		return "판단 근거 부족 · 최신 점검 결과 확인"
	}
	return "자동 처리 보류 · 장애 근거와 복구 조건 확인"
}

type handoffItem struct {
	key      string
	decision autopilotDecision
	row      recoveryReview
}

func handoffAllowed(p automationConfig, version string) bool {
	return p.Enabled && !p.Paused && p.Mode == "autonomous" && p.policyAuthorized() && p.PolicyVersion == version
}

func (h *handoffService) save() bool {
	return !h.cfg.Send || writeMuseumJSON(h.path, h.records) == nil
}

func (h *handoffService) process(ctx context.Context, c *conversationCoordinator, r handoffRound, now time.Time) bool {
	h.work.Lock()
	defer h.work.Unlock()
	p := c.automation.get()
	if ctx.Err() != nil || !handoffAllowed(p, r.policy) {
		return true
	}
	if r.revision != h.revision || h.status().Mode == "storage_error" || len(h.cfg.Routes) == 0 {
		return true
	}
	view := h.initial()
	view.Checked = &now
	decisions, _ := c.readiness(c.autopilot.status())
	sort.SliceStable(decisions, func(a, b int) bool {
		if (decisions[a].State == "failed") != (decisions[b].State == "failed") {
			return decisions[a].State == "failed"
		}
		return decisions[a].Priority > decisions[b].Priority
	})
	batches := map[handoffBatch][]handoffItem{}
	var tracked []escalationCase
	live := map[string]bool{}
	for _, d := range decisions {
		row, ok := r.rows[d.ID]
		if !ok || row.Owner != d.ID || d.Scope != "current" {
			continue
		}
		i, ok := c.store.Get(d.ID)
		if !ok || p.allows(i, now) != nil || handoffReason(d, row, i) == "" {
			continue
		}
		route := h.cfg.route(i.Host, i.Unit)
		if route.Email == "" && route.Webhook == "" {
			view.Unrouted++
			continue
		}
		ec := escalationCase{id: i.ID, node: i.NodeID, host: i.Host, unit: i.Unit, route: route}
		tracked = append(tracked, ec)
		current := h.stage(ec, now, live)
		if current.AcknowledgedBy != "" {
			continue
		}
		for _, dest := range ec.route.levels()[current.Level].destinations() {
			key := ec.deliveryKey(dest)
			live[key] = true
			rec := h.records[key]
			if rec.State == "" {
				rec = handoffRecord{State: "waiting", Since: now}
			}
			rec.Last = now
			h.records[key] = rec
			switch rec.State {
			case "simulated", handoffAccepted, handoffUnknown, handoffFailed:
				continue
			case handoffRetry:
				if now.Before(rec.Next) {
					continue
				}
			case "waiting":
				wait := route.Wait
				if wait == 0 {
					wait = h.cfg.WaitMinutes
				}
				if current.Level == 0 && d.State != "failed" && now.Sub(rec.Since) < time.Duration(wait)*time.Minute {
					view.Waiting++
					continue
				}
			default:
				return false
			}
			batch := handoffBatch{dest, current.Level}
			batches[batch] = append(batches[batch], handoffItem{key, d, row})
			view.Due++
		}
	}
	for key, rec := range h.records {
		if !live[key] && (rec.State == "waiting" || now.Sub(rec.Last) > 30*24*time.Hour) {
			delete(h.records, key)
		}
	}
	if !h.save() {
		return false
	}
	if h.cfg.Send {
		for batch, items := range batches {
			if h.stopping.Load() || ctx.Err() != nil || !handoffAllowed(c.automation.get(), r.policy) {
				break
			}
			sent, ok := h.sendBatch(ctx, c, r.policy, batch, items, now)
			if !ok {
				return false
			}
			view.Due -= sent
		}
	}
	if !h.cfg.Send {
		for _, items := range batches {
			for _, item := range items[:min(len(items), 8)] {
				rec := h.records[item.key]
				rec.State = "simulated"
				rec.Received = now
				h.records[item.key] = rec
			}
		}
	}
	for _, ec := range tracked {
		view.Items = append(view.Items, h.stage(ec, now, nil))
	}
	for key := range live {
		switch h.records[key].State {
		case handoffAccepted:
			view.Accepted++
		case handoffUnknown:
			view.Unknown++
		case handoffRetry:
			view.Retry++
		case handoffFailed:
			view.Failed++
		}
	}
	h.setStatus(view)
	return true
}

func (h *handoffService) sendBatch(ctx context.Context, c *conversationCoordinator, version string, batch handoffBatch, items []handoffItem, now time.Time) (int, bool) {
	nodes := map[string]core.NodeStatus{}
	for _, n := range c.store.Nodes() {
		nodes[n.Host] = n
	}
	busy := map[string]bool{}
	for _, a := range c.autopilot.status() {
		busy[a.Host] = true
	}
	dest := batch.dest
	lines := []string{"[KIKI Incident AI] 자동 복구 미완료 · " + escalationNames[batch.level] + " 확인 요청"}
	var keys []string
	for _, item := range items {
		d := item.decision
		i, ok := c.store.Get(d.ID)
		if !ok || busy[i.Host] || i.Host != d.Host || i.Unit != d.Unit || c.automation.get().allows(i, time.Now()) != nil {
			continue
		}
		scope, _ := core.IncidentScopeForNode(i, nodes[i.Host], time.Now())
		reason := handoffReason(d, item.row, i)
		if scope != "current" || reason == "" {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s / %s (%s) · %s", handoffLabel(i.Host), handoffLabel(i.Unit), handoffLabel(i.ID), reason))
		keys = append(keys, item.key)
		if len(keys) == 8 {
			break
		}
	}
	if len(keys) == 0 {
		return 0, true
	}
	if h.cfg.BaseURL != "" {
		base := strings.TrimRight(h.cfg.BaseURL, "/")
		lines = append(lines, "처리 접수 "+base+"/#autopilot", "장애 상세 "+base+"/#incidents")
	}
	if h.stopping.Load() || ctx.Err() != nil || !handoffAllowed(c.automation.get(), version) {
		return 0, true
	}
	// Persist before I/O. A crash after remote acceptance must not cause a second send.
	for _, k := range keys {
		rec := h.records[k]
		rec.State = handoffUnknown
		rec.Attempts++
		h.records[k] = rec
	}
	if !h.save() {
		return 0, false
	}
	result := h.deliver(ctx, dest, strings.Join(lines, "\n"))
	for _, k := range keys {
		rec := h.records[k]
		rec.State = result
		if result == handoffAccepted {
			rec.Received = time.Now().UTC()
		}
		if result == handoffRetry {
			if rec.Attempts >= 3 {
				rec.State = handoffFailed
			} else {
				rec.Next = now.Add(time.Duration(rec.Attempts*5) * time.Minute)
			}
		}
		h.records[k] = rec
	}
	return len(keys), h.save()
}
