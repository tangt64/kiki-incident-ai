package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Automatic execution remains constrained by the existing incident and plan approvals.
func (v automationConfig) allows(i core.Incident, now time.Time) error {
	if v.Paused {
		return errors.New("오토파일럿 일시정지 · 자동 실행 차단")
	}
	if v.Mode == "observe" {
		return errors.New("오토파일럿 관찰 모드 · 진단과 제안만 수행")
	}
	if len(v.Hosts) > 0 {
		allowed := false
		for _, h := range v.Hosts {
			if h == i.Host {
				allowed = true
			}
		}
		if !allowed {
			return errors.New("오토파일럿 허용 노드에 포함되지 않습니다")
		}
	}
	for _, u := range v.ExcludedServices {
		if u == i.Unit {
			return errors.New("오토파일럿 제외 서비스입니다")
		}
	}
	if v.StartHour != v.EndHour {
		// Fixed KST offset avoids reliance on the host timezone or tzdata installation.
		h := now.In(time.FixedZone("Asia/Seoul", 9*60*60)).Hour()
		ok := h >= v.StartHour && h < v.EndHour
		if v.StartHour > v.EndHour {
			ok = h >= v.StartHour || h < v.EndHour
		}
		if !ok {
			return errors.New("오토파일럿 실행 시간대 밖입니다 (한국 시간)")
		}
	}
	return nil
}

type autopilotRuntime struct {
	mu      sync.Mutex
	active  map[string]context.CancelFunc
	details map[string]autopilotActivity
}
type autopilotActivity struct {
	Host       string    `json:"host"`
	Unit       string    `json:"unit"`
	IncidentID string    `json:"incident_id"`
	Stage      string    `json:"stage"`
	StartedAt  time.Time `json:"started_at"`
}

func (a *autopilotRuntime) stage(host, unit, id, stage string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.details == nil {
		a.details = map[string]autopilotActivity{}
	}
	if _, ok := a.active[host]; ok {
		started := a.details[host].StartedAt
		a.details[host] = autopilotActivity{Host: host, Unit: unit, IncidentID: id, Stage: stage, StartedAt: started}
	}
}
func (a *autopilotRuntime) status() []autopilotActivity {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []autopilotActivity{}
	for host := range a.active {
		v := a.details[host]
		v.Host = host
		if v.Stage == "" {
			v.Stage = "준비"
		}
		out = append(out, v)
	}
	return out
}

func (a *autopilotRuntime) begin(ctx context.Context, host string, s *automationSettings) (context.Context, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v := s.get()
	if v.Paused || !v.Enabled || v.Mode == "observe" {
		return ctx, nil, errors.New("오토파일럿 자동 실행이 중지되었습니다")
	}
	if a.active == nil {
		a.active = map[string]context.CancelFunc{}
	}
	if _, ok := a.active[host]; ok {
		return ctx, nil, errors.New("이 노드의 오토파일럿 작업이 이미 진행 중입니다")
	}
	child, cancel := context.WithCancel(ctx)
	a.active[host] = cancel
	if a.details == nil {
		a.details = map[string]autopilotActivity{}
	}
	a.details[host] = autopilotActivity{Host: host, StartedAt: time.Now().UTC()}
	return child, func() { a.mu.Lock(); defer a.mu.Unlock(); cancel(); delete(a.active, host); delete(a.details, host) }, nil
}
func (a *autopilotRuntime) stop(s *automationSettings, v automationConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := s.save(v); err != nil {
		return err
	}
	for _, cancel := range a.active {
		cancel()
	}
	return nil
}
func (a *autopilotRuntime) hosts() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	for h := range a.active {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

type autopilotJob struct {
	ID       string              `json:"id"`
	Host     string              `json:"host"`
	Unit     string              `json:"unit"`
	Status   string              `json:"status"`
	At       time.Time           `json:"at"`
	Runs     []core.RunbookRun   `json:"runs"`
	Messages []core.AgentMessage `json:"messages"`
	Reason   string              `json:"reason"`
}

func autopilotJobs(s *core.Store) []autopilotJob {
	result := []autopilotJob{}
	messages := s.RecentAgentMessages(1000)
	for _, i := range s.List() {
		job := autopilotJob{ID: i.ID, Host: i.Host, Unit: i.Unit, Status: "검토 · 실행 기록 없음", Runs: []core.RunbookRun{}, Messages: []core.AgentMessage{}}
		for _, r := range i.RunbookRuns {
			if r.Runbook == autoRepairRunbookID {
				r.Output = "" // Full output is fetched when the user opens a run.
				job.Runs = append(job.Runs, r)
				if r.At.After(job.At) {
					job.At = r.At
				}
				if r.Mode == "execute" {
					if r.ExitCode == 0 {
						job.Status = "실행 완료 · 복구 확인 필요"
					} else {
						job.Status = "실행 실패"
					}
				} else if r.ExitCode != 0 {
					job.Status = "점검 실패"
				} else if len(job.Runs) == 1 {
					job.Status = "사전 점검 통과 · 실행 대기"
				}
			}
		}
		for _, m := range messages {
			if m.IncidentID == i.ID && m.Execution == nil && m.Source != "user" && m.RoundID != "" {
				job.Messages = append(job.Messages, m)
				if m.Role == "autopilot" || m.Source == "rules" && m.Role == "auditor" {
					job.Reason = m.Text
				}
				if m.At.After(job.At) {
					job.At = m.At
				}
			}
		}
		if len(job.Runs) == 0 && len(job.Messages) == 0 {
			continue
		}
		if i.Status == "resolved" {
			job.Status = "장애 해결 기록됨"
		}
		result = append(result, job)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].At.After(result[j].At) })
	return result
}

func registerAutopilot(mux *http.ServeMux, root string, s *core.Store, settings *automationSettings, runtime *autopilotRuntime, activities *agentActivityRegistry, executionReady bool, coordinators ...*conversationCoordinator) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if root != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
			return true
		}
		http.Error(w, "administrator token required", 403)
		return false
	}
	if len(coordinators) > 0 && coordinators[0] != nil {
		registerEscalation(mux, coordinators[0])
	}
	mux.HandleFunc("GET /api/autopilot", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		active := runtime.status()
		decisions := []autopilotDecision{}
		counts := map[string]int{}
		if len(coordinators) > 0 && coordinators[0] != nil {
			decisions, counts = coordinators[0].readiness(active)
		}
		data := map[string]any{"name": "KIKI Autopilot", "policy": settings.get(), "active_hosts": runtime.hosts(), "active_tasks": active, "goal": autopilotGoal(s, settings.get(), active), "activities": activities.snapshot(), "execution_ready": executionReady, "decisions": decisions, "counts": counts, "checked_at": time.Now().UTC(), "capabilities": map[string]any{"autonomous_engine": "ansible", "retry_limit": 1, "node_concurrency": 1, "burst_concurrency": 2, "requires_approval": settings.get().Mode != "autonomous", "requires_policy_approval": true, "supported_repair": "failed systemd service restart; verified failed rootful Podman container start; managed duplicate retirement", "llm_code_rewrite": false, "cancel_remote_guaranteed": false}}
		if len(coordinators) > 0 && coordinators[0] != nil && coordinators[0].monitorStatus != nil {
			data["monitor"] = coordinators[0].monitorStatus()
			if f := coordinators[0].sweep; f != nil {
				data["sweep"] = f.snapshot()
				if root != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
					status := f.alerts.status()
					data["handoff"] = status
					data["handoff_items"] = status.Items
				} else if actor := museumActor(r); actor.Role == "operator" {
					if status := f.alerts.forActor(actor); len(status.Items) > 0 {
						data["handoff"] = status
						data["handoff_items"] = status.Items
					}
				}
			}
		}
		if r.URL.Query().Get("view") != "overview" {
			data["jobs"] = autopilotJobs(s)
			data["events"] = s.RecentAgentMessages(1000)
		}
		respond(w, 200, data)
	})
	mux.HandleFunc("GET /api/autopilot/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		data := map[string]any{"policy": settings.get(), "execution_ready": executionReady, "active_tasks": runtime.status(), "goal": autopilotGoal(s, settings.get(), runtime.status()), "checked_at": time.Now().UTC()}
		if len(coordinators) > 0 && coordinators[0] != nil && coordinators[0].monitorStatus != nil {
			data["monitor"] = coordinators[0].monitorStatus()
		}
		respond(w, 200, data)
	})
	mux.HandleFunc("PUT /api/autopilot/policy", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var v automationConfig
		if !decode(w, r, &v) {
			return
		}
		// Extended manual handling is configured separately from automatic repair.
		v.NonSystemd = settings.get().NonSystemd
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		v.PolicyApprovedBy = actor.Label + " (" + actor.ID + ")"
		if actor.ID == "" {
			v.PolicyApprovedBy = "administrator"
		}
		v.PolicyApprovedAt = time.Now().UTC()
		v.PolicyVersion = fmt.Sprintf("policy-%d", v.PolicyApprovedAt.UnixNano())
		for _, h := range v.Hosts {
			found := false
			for _, n := range s.Nodes() {
				if n.Host == h && n.Registered {
					found = true
				}
			}
			if !found {
				http.Error(w, "허용 목록에 등록되지 않은 노드가 있습니다", 400)
				return
			}
		}
		for _, u := range v.ExcludedServices {
			if strings.TrimSpace(u) == "" || len(u) > 256 || strings.ContainsAny(u, "\n\r") {
				http.Error(w, "제외 서비스 이름을 확인하세요", 400)
				return
			}
		}
		var err error
		if v.Paused || !v.Enabled || v.Mode == "observe" {
			err = runtime.stop(settings, v)
		} else {
			err = settings.save(v)
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_, err = s.AddAgentMessage(core.AgentMessage{Role: "auditor", Source: "policy", Text: fmt.Sprintf("오토파일럿 정책 승인 · %s · 승인자 %s · 활성화 %t · 단계 %s · 일시정지 %t · 허용 노드 %d대 · 심각 장애 우선 %t", v.PolicyVersion, v.PolicyApprovedBy, v.Enabled, v.Mode, v.Paused, len(v.Hosts), v.prioritize())})
		if err != nil {
			http.Error(w, "정책 저장 완료 · 변경 기록 저장 실패", 500)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("POST /api/autopilot/stop", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		v := settings.get()
		v.Paused = true
		if err := runtime.stop(settings, v); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_, err := s.AddAgentMessage(core.AgentMessage{Role: "auditor", Source: "policy", Text: "오토파일럿 긴급 중지 · 신규 자동 실행 차단 · 진행 중 자동 작업 취소 요청. 이미 적용된 원격 변경은 실제 노드 상태를 확인하세요."})
		if err != nil {
			http.Error(w, "긴급 중지 적용 · 기록 저장 실패", 500)
			return
		}
		respond(w, 200, map[string]any{"policy": v, "message": "신규 자동 실행 차단 · 진행 작업 취소 요청 완료. 이미 적용된 원격 변경은 되돌리지 않습니다."})
	})
}
