package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
)

type recoveryReview struct {
	Checks   []causeProgress `json:"checks,omitempty"`
	ID       string          `json:"id"`
	Owner    string          `json:"owner"`
	Stage    string          `json:"stage"`
	Reason   string          `json:"reason"`
	At       time.Time       `json:"at"`
	Sources  []string        `json:"sources,omitempty"`
	Template string          `json:"template,omitempty"`
	Job      string          `json:"job,omitempty"`
	Draft    string          `json:"draft,omitempty"`
}
type sweepState struct {
	Running  bool                      `json:"running"`
	Mode     string                    `json:"mode"`
	Started  time.Time                 `json:"started"`
	Finished time.Time                 `json:"finished"`
	Archived int                       `json:"archived"`
	Total    int                       `json:"total"`
	Reviewed int                       `json:"reviewed"`
	Groups   int                       `json:"groups"`
	Closed   int                       `json:"closed"`
	Rows     map[string]recoveryReview `json:"rows"`
}
type recoverySweep struct {
	alerts           *handoffService
	mu               sync.Mutex
	consulting       map[string]time.Time
	state            sweepState
	ctx              context.Context
	vector           *knowledge.Service
	museum           *museumService
	code             *automationCodeService
	nextResourceScan time.Time
	cache            map[string]cachedAdvice
}

func (s *recoverySweep) snapshot() sweepState {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.state
	v.Rows = map[string]recoveryReview{}
	for k, r := range s.state.Rows {
		v.Rows[k] = r
	}
	return v
}
func (s *recoverySweep) record(v recoveryReview) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.At = time.Now().UTC()
	s.state.Rows[v.ID] = v
	s.state.Reviewed++
	if v.Stage == "closed" {
		s.state.Closed++
	}
}
func failedExecution(i core.Incident) bool {
	for _, r := range i.RunbookRuns {
		if r.Mode == "execute" && r.ExitCode != 0 {
			return true
		}
	}
	return false
}
func executionSeen(i core.Incident) bool {
	for _, r := range i.RunbookRuns {
		if r.Mode == "execute" {
			return true
		}
	}
	return false
}
func restartBarrier(i core.Incident) string { return evidenceBarrier(i, false) }

// Only the observation path can supersede a historical duplicate definition.
func evidenceBarrier(i core.Incident, observing bool) string {
	if i.ArchivedServiceEvidence {
		return "보관된 서비스 근거 대조 필요"
	}
	if i.Environment == "validation" {
		return "검증 환경 · 운영 복구 제외"
	}
	if core.IsContainerTask(i) {
		return "컨테이너 작업 실패 · 상위 서비스 재시작 금지"
	}
	if core.IsLatency(i) {
		return "HTTP 성공 응답 지연 · 서비스 재시작 대신 지연 분포와 의존성 확인"
	}
	if i.Resource != nil {
		return "자원 수명주기 감사 대상 · SSH 복구 금지"
	}
	if child := core.UserChild(i); child != "" {
		return "하위 유닛 " + child + " 실패 · 상위 " + i.Unit + " 재시작과 정상 판정 보류"
	}
	if strings.HasPrefix(i.Unit, "systemd-coredump@") {
		return "일시적인 코어 덤프 처리 단위입니다. 재시작 대신 원본 프로세스와 덤프 처리 결과를 확인하세요."
	}
	if !inspectUnitPattern.MatchString(i.Unit) {
		return ""
	}
	for _, e := range i.Evidence {
		text := strings.ToLower(e.Message)
		for _, p := range []string{"duplicate log entry", "configuration error", "syntax error", "failed to parse", "bad configuration", "invalid configuration", "address already in use", "no space left on device", "read-only file system", "dependency failed"} {
			if strings.Contains(text, p) {
				if p == "duplicate log entry" {
					if observing && i.Unit == "logrotate.service" {
						continue
					}
					return "로그 순환 설정 중복 · 중복 경로와 관리 파일을 대조하고 백업 후 단일 정의로 정리한 뒤 logrotate -d 검사 필요"
				}
				return "재시작 보류 · 원인 확인 필요 (" + p + ")"
			}
		}
	}
	return ""
}
func groupKey(i core.Incident) string {
	if core.IsPAMReleaseFailure(i) {
		return i.Host + "\x00" + i.NodeID + "\x00pam-release"
	}
	if i.Unit == "" && i.NodeID != "" && i.Environment == "" && !i.Demo && i.SecurityRule == nil && i.ClusterProvider == "" && i.Key != "" && strings.HasPrefix(i.Key, i.Host+"|") && !strings.Contains(i.Key, "|loki:") {
		return i.Host + "\x00" + i.NodeID + "\x00signal:" + i.Key
	}
	if i.Unit == "" || i.SecurityRule != nil || i.ClusterProvider != "" || i.Demo {
		return i.ID
	}
	return i.Host + "\x00" + i.NodeID + "\x00" + i.Unit + "\x00" + core.UserChild(i)
}
func (s *recoverySweep) guard(i core.Incident) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.Rows[i.ID]
	if !ok {
		return "전체 재평가 대기"
	}
	if r.At.Before(i.LastSeen) && r.Stage == "assessed" {
		return "새 근거 재평가 대기"
	}
	if r.Owner != "" && r.Owner != i.ID {
		return "동일 대상의 대표 장애에서 처리 중 · " + r.Owner
	}
	switch r.Stage {
	case "hold", "alternative", "review", "waiting", "excluded", "checking":
		return r.Reason
	}
	return ""
}
func (c *conversationCoordinator) startSweep(mode string, checks []core.NodeInspection) error {
	return c.startReview(mode, checks, false)
}

func (c *conversationCoordinator) startReview(mode string, checks []core.NodeInspection, scheduled bool) error {
	s := c.sweep
	p := c.automation.get()
	if !p.Enabled || p.Paused || !p.policyAuthorized() {
		return errors.New("승인된 활성 정책이 필요합니다")
	}
	s.mu.Lock()
	if s.state.Running {
		s.mu.Unlock()
		return errors.New("이미 재평가 중입니다")
	}
	s.state.Running = true
	s.state.Mode = mode
	s.mu.Unlock()
	go c.runReview(s.ctx, p, mode, checks, scheduled)
	return nil
}
func (c *conversationCoordinator) sweepPass(ctx context.Context, p automationConfig, mode string, checks []core.NodeInspection) {
	c.runReview(ctx, p, mode, checks, false)
}

func (c *conversationCoordinator) runReview(ctx context.Context, p automationConfig, mode string, checks []core.NodeInspection, scheduled bool) {
	s := c.sweep
	defer func() { s.mu.Lock(); s.state.Running = false; s.state.Finished = time.Now().UTC(); s.mu.Unlock() }()
	nodes := map[string]core.NodeStatus{}
	for _, n := range c.store.Nodes() {
		if n.Registered {
			nodes[n.Host] = n
		}
	}
	groups := map[string][]core.Incident{}
	keys := []string{}
	archived := 0
	all := c.store.List()
	sort.SliceStable(all, func(a, b int) bool { return all[a].LastSeen.After(all[b].LastSeen) })
	for _, i := range all {
		if i.Resource != nil || i.Status == "resolved" {
			continue
		}
		n := nodes[i.Host]
		if scope, _ := core.IncidentScopeForNode(i, n, time.Now()); scope == "history" {
			archived++
			continue
		}
		// 이전 등록 세대가 없고 현재 등록과 일치하는 레거시 기록만 같은 대상으로 묶는다.
		target := i
		if target.NodeID == "" && core.IncidentMatchesNode(i, n) {
			target.NodeID = n.NodeID
		}
		key := groupKey(target)
		if len(groups[key]) == 0 {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], i)
	}
	state := sweepState{Archived: archived, Running: true, Started: time.Now().UTC(), Mode: mode, Rows: map[string]recoveryReview{}}
	chosen := []string{}
	for _, k := range keys {
		g := groups[k]
		pick := mode == "all"
		for _, i := range g {
			scope, _ := core.IncidentScopeForNode(i, nodes[i.Host], time.Now())
			if mode == "failed" && failedExecution(i) || mode == "review" && scope == "review" {
				pick = true
			}
		}
		if !pick {
			continue
		}
		chosen = append(chosen, k)
		for _, i := range g {
			state.Rows[i.ID] = recoveryReview{ID: i.ID, Owner: g[0].ID, Stage: "waiting", Reason: "재평가 대기"}
			state.Total++
		}
	}
	batch := &discoveryBatch{groups: map[string][]core.Incident{}, seen: map[string]bool{}, facts: map[string]*targetFacts{}}
	for _, key := range chosen {
		for _, item := range groups[key] {
			if core.IsPAMReleaseFailure(item) {
				continue
			}
			if item.Observation == nil || !inspectUnitPattern.MatchString(item.Unit) || item.Unit == "rsyslog.service" || item.Unit == "podman-restart.service" || strings.HasPrefix(item.Unit, "user@") || strings.HasPrefix(item.Unit, "systemd-coredump@") {
				batch.groups[item.Host] = append(batch.groups[item.Host], item)
			}
		}
	}
	state.Groups = len(chosen)
	s.mu.Lock()
	if mode != "all" {
		for id, r := range s.state.Rows {
			if _, ok := state.Rows[id]; !ok {
				state.Rows[id] = r
			}
		}
	}
	s.state = state
	for id := range s.consulting {
		if _, ok := state.Rows[id]; !ok {
			delete(s.consulting, id)
		}
	}
	s.mu.Unlock()
	verified := map[string]bool{}
	for _, k := range chosen {
		if ctx.Err() != nil {
			return
		}
		g := groups[k]
		current := c.automation.get()
		if current.PolicyVersion != p.PolicyVersion || current.Paused || !current.Enabled {
			return
		}
		s.mu.Lock()
		row := s.state.Rows[g[0].ID]
		row.Stage = "checking"
		row.Reason = "정책과 현재 상태 확인 중"
		s.state.Rows[row.ID] = row
		s.mu.Unlock()
		host := g[0].Host
		if !verified[host] && (mode == "all" || mode == "review") {
			verified[host] = true
			c.reconcileObserved(ctx, current, nodes[host], checks, all, mode)
		}
		remaining := []core.Incident{}
		for _, entry := range g {
			if live, ok := c.store.Get(entry.ID); ok && live.Status == "resolved" {
				reason := "검증 완료"
				if live.AgentReview != nil {
					reason = live.AgentReview.Reason
				}
				s.record(recoveryReview{ID: entry.ID, Owner: g[0].ID, Stage: "closed", Reason: reason})
			} else {
				remaining = append(remaining, entry)
			}
		}
		if len(remaining) > 0 {
			c.reviewGroup(ctx, p, remaining, nodes[host], checks, mode, batch)
		}
	}
	if mode == "all" && time.Now().After(s.nextResourceScan) {
		s.nextResourceScan = time.Now().Add(15 * time.Minute)
		c.scanResources(ctx, p, nodes)
	}
	// 수동 재평가에서는 실행하지 않는다. 이번 정기 회차가 완료된 뒤에만
	// 현재 정책과 각 대상의 최신 SSH 근거로 실행 후보를 선택한다.
	if scheduled && mode == "all" && ctx.Err() == nil {
		current := c.automation.get()
		if current.Enabled && !current.Paused && current.PolicyVersion == p.PolicyVersion {
			c.coordinate(ctx, "scheduled", checks)
			for id, row := range s.snapshot().Rows {
				if row.Stage != "assessed" {
					continue
				}
				if incident, ok := c.store.Get(id); ok && incident.Status == "resolved" {
					s.mu.Lock()
					row.Stage, row.Reason, row.At = "closed", "SSH 복구 검증 후 자동 종결", time.Now().UTC()
					s.state.Rows[id] = row
					s.state.Closed++
					delete(s.consulting, id)
					s.mu.Unlock()
				}
			}
			if ctx.Err() == nil {
				s.alerts.offer(s, current)
			}
		}
	}
}
func (c *conversationCoordinator) reviewGroup(ctx context.Context, p automationConfig, g []core.Incident, n core.NodeStatus, checks []core.NodeInspection, mode string, batch *discoveryBatch) {
	s := c.sweep
	i := g[0]
	started := time.Now()
	c.hand(i.ID, "autopilot", "observer", "start", "대표 장애와 정책 범위 확인", time.Time{})
	reasons := map[string]string{}
	v := recoveryReview{ID: i.ID, Owner: i.ID, Stage: "excluded"}
	traces := map[string][]causeProgress{}
	for _, item := range g {
		traces[item.ID] = checksFor(item)
	}
	defer func() {
		defer func() {
			if current, ok := c.store.Get(i.ID); ok && current.Status != "resolved" {
				c.hand(i.ID, "autopilot", "", v.Stage, v.Reason, started)
			}
		}()
		for _, entry := range g {
			row := v
			row.ID = entry.ID
			row.Checks = traces[entry.ID]
			if live, ok := c.store.Get(entry.ID); ok && live.Status == "resolved" {
				row.Stage = "closed"
				c.confirmCrew(live.ID)
				row.Reason = "정상 복귀 재검증 완료"
				if live.AgentReview != nil && live.AgentReview.Action == "close" {
					row.Reason = live.AgentReview.Reason
				}
			} else if reason := reasons[row.ID]; reason != "" {
				row.Stage = "review"
				row.Reason = reason
			} else if row.ID != row.Owner {
				row.Stage = "grouped"
				row.Reason = "동일 대상 · 대표 장애에서 검토"
			}
			if f := batch.facts[entry.ID]; f != nil && f.Detail != "" && row.Stage != "closed" {
				if live, ok := c.store.Get(entry.ID); ok && live.LastSeen.Equal(entry.LastSeen) && live.NodeID == entry.NodeID {
					row.Reason = "기능 검사 · " + f.Detail + " · " + row.Reason
				}
			}
			if row.Owner != row.ID && row.Stage != "closed" {
				row.Reason += " · 동일 대상 대표 장애 " + row.Owner
			}
			s.record(row)
		}
	}()
	scope := p
	scope.Mode = "automatic"
	if i.Demo || strings.HasPrefix(i.Host, "demo-") || i.SecurityRule != nil || i.ClusterProvider != "" || !n.Registered || !core.IncidentMatchesNode(i, n) {
		v.Reason = "등록 세대·보안·모의·클러스터 범위 확인 필요"
		return
	}
	if err := scope.allows(i, time.Now()); err != nil {
		v.Reason = err.Error()
		return
	}
	fresh := false
	for _, ch := range checks {
		if ch.Host == i.Host && ch.Status != "unknown" && (ch.NodeID == "" || ch.NodeID == n.NodeID) && time.Since(ch.At) >= 0 && time.Since(ch.At) <= 3*time.Minute {
			fresh = true
		}
	}
	if !fresh {
		v.Stage = "hold"
		v.Reason = "3분 이내 노드 점검 근거 대기"
		return
	}
	if core.IsPAMReleaseFailure(i) {
		v.Stage = "review"
		v.Reason = c.verifyPAM(ctx, n, g, p)
		return
	}
	if p.NonSystemd && p.policyAuthorized() && !batch.seen[i.Host] && len(batch.groups[i.Host]) > 0 {
		batch.discover(ctx, c, n, i, scope)
	}
	if mode == "all" && p.Mode == "autonomous" && p.NonSystemd && p.policyAuthorized() && proofGoal(i) != "" && (dumpUnit.MatchString(i.Unit) || evidenceBarrier(i, true) == "") {
		v.Stage = "review"
		for _, item := range g {
			if core.IncidentMatchesNode(item, n) && scope.allows(item, time.Now()) == nil {
				reasons[item.ID] = "자동 기능 재검증 · " + c.verifyFunction(ctx, item, n, batch)
			}
		}
		v.Reason = reasons[i.ID]
		return
	}
	if child := core.UserChild(i); child != "" {
		v.Stage = "review"
		v.Reason = restartBarrier(i)
		return
	}
	if i.Key == i.Host+"|monitoring" {
		c.prepareResourceReview(i, checks)
		if mode == "all" {
			c.prepareManagedDuplicateRecovery(ctx, p, i, checks)
		}
		v.Stage = "observed"
		v.Reason = "자원 지표 및 중복 컨테이너 검토"
		return
	}
	if !inspectUnitPattern.MatchString(i.Unit) && !(c.runbooks.extendedEnabled() && containerID(i.Unit) != "") {
		v.Stage = "review"
		v.Reason = "서비스 식별 불가 · 수동 영향 확인 필요"
		if containerID(i.Unit) == "" {
			done := c.activities.begin("investigator", "ssh", "장애 대상 대조", c.activities.targets([]string{i.Host}))
			for _, item := range g {
				if !core.IncidentMatchesNode(item, n) || scope.allows(item, time.Now()) != nil {
					continue
				}
				summary := batch.discover(ctx, c, n, item, scope)
				if hint := reviewHint(item); hint != "" {
					reasons[item.ID] = hint
					if item.Environment != "validation" && !core.IsLatency(item) && core.SessionClass(item) == "" {
						reasons[item.ID] = batch.reviewSession(ctx, c, n, item, p, hint)
					}
				} else {
					reasons[item.ID] = batch.reviewSession(ctx, c, n, item, p, summary)
				}
			}
			done(ctx.Err())
			if reasons[i.ID] != "" {
				v.Reason = reasons[i.ID]
			}
		}
		return
	}
	finish := c.activities.begin("autopilot", "ssh", "장애 재평가 · "+i.Unit, c.activities.targets([]string{i.Host}))
	defer finish(nil)
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	latest, ok := c.store.Get(i.ID)
	if !ok || latest.Status == "resolved" || !i.LastSeen.Equal(latest.LastSeen) {
		v.Reason = "장애 근거 변경 · 다시 평가 예정"
		return
	}
	c.hand(i.ID, "observer", "investigator", "start", "최근 노드 근거 확인 · 서비스 상태 조회", time.Time{})
	inspected := c.activities.begin("investigator", "ssh", "대상 상태 확인", nil)
	d := c.runbooks.assessResponse(ctx, i)
	inspected(ctx.Err())
	if ctx.Err() != nil {
		v.Stage = "hold"
		v.Reason = "SSH 검사 시간 초과"
		return
	}
	if d.Address != n.Address || d.Address == "" {
		v.Reason = "점검 도중 대상 주소 변경"
		return
	}
	if mixedService(i) && c.runbooks.mixedEndpoint(i) == "" {
		v.Stage = "hold"
		v.Reason = mixedHold
		return
	}
	if mode == "all" && p.Mode == "autonomous" && !mixedService(i) && s.museum.advanceAlternative(ctx, i, d, &v) {
		c.hand(i.ID, "auditor", "", v.Stage, v.Reason, time.Time{})
		return
	}
	if d.Need == "unnecessary" {
		v.Stage = "review"
		v.Reason = "정상 관측 · 두 번째 확인 또는 장애 원인 확인 필요"
		if !runtimeFailureEvidence(i) {
			v.Reason = "현재 실행 상태 정상 · 최초 장애가 서비스 중단인지 확인되지 않아 기능 검증 필요"
			if i.Unit == "sshd.service" || d.Source == "ssh-podman" {
				v.Reason = d.Reason
			}
		}
		for _, item := range g {
			if ctx.Err() != nil {
				reasons[item.ID] = "점검 시간 초과 · 다음 회차 대기"
				continue
			}
			if item.ID != i.ID {
				if !core.IncidentMatchesNode(item, n) || scope.allows(item, time.Now()) != nil {
					reasons[item.ID] = "대상 또는 정책 범위 확인 필요"
					continue
				}
				d = c.runbooks.assessResponse(ctx, item)
			}
			if d.Need != "unnecessary" || d.Address != n.Address {
				reasons[item.ID] = "현재 대상 정상 상태 재확인 필요"
				continue
			}
			if reason := c.revalidatePastIncident(context.WithValue(ctx, causeTraceKey{}, traces[item.ID]), item, d); reason != "" {
				reasons[item.ID] = reason
				if item.ID == i.ID {
					v.Reason = reason
				}
			}
		}
		return
	}
	barrier := ""
	if strings.Contains(d.Reason, "duplicate log entry") {
		barrier = d.Reason
	}
	attempted := false
	for _, item := range g {
		if b := restartBarrier(item); b != "" {
			barrier = b
		}
		attempted = attempted || executionSeen(item)
	}
	if barrier != "" || attempted || d.Need != "required" || mode == "review" {
		v.Stage = "hold"
		v.Reason = holdExplanation(d.Reason, barrier, attempted)
		d.Reason = v.Reason
		d.Runbook = "inspect"
		d.Need = "investigate"
		if err := c.store.RecordObservedDiagnosis(i.ID, d); err != nil {
			v.Reason = "근거 변경 · 재점검 대기"
			return
		}
		if mode != "review" && (barrier != "" || attempted) && d.ServiceState == "failed" {
			c.hand(i.ID, "investigator", "librarian", "hold", "재시작 보류 · 검증 사례와 대안 요청", time.Time{})
			s.advise(ctx, c, i, &v, mode == "failed")
		}
		return
	}
	if mode != "all" {
		v.Stage = "review"
		v.Reason = "상태 확인 완료 · 다음 정기 정책 평가 대기"
		return
	}
	if live := c.automation.get(); live.PolicyVersion != p.PolicyVersion || live.Paused || !live.Enabled {
		v.Reason = "정책 변경"
		return
	}
	c.hand(i.ID, "investigator", "proposer", "ready", "현재 상태 확인 · 정책 내 복구안 검토", time.Time{})
	c.prepareAssessed(ctx, p, i, d)
	v.Stage = "assessed"
	v.Reason = "SSH 확인 · 정책 및 실행 조건 재검토"
}
func (c *conversationCoordinator) registerSweep(mux *http.ServeMux, root string) {
	c.registerRotation(mux, root)
	mux.HandleFunc("POST /api/autopilot/reassess", func(w http.ResponseWriter, r *http.Request) {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "관리자 전용", 403)
			return
		}
		mode := r.URL.Query().Get("mode")
		if mode != "all" && mode != "failed" && mode != "review" {
			http.Error(w, "대상 범위를 확인하세요", 400)
			return
		}
		checks := []core.NodeInspection{}
		for _, n := range c.store.Nodes() {
			if n.Registered {
				checks = append(checks, c.store.Inspections(n.Host, 1)...)
			}
		}
		if err := c.startSweep(mode, checks); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 202, map[string]string{"mode": mode})
	})
}

func holdExplanation(current, barrier string, attempted bool) string {
	reason := current
	if barrier != "" && barrier != current && !strings.Contains(current, "설정 검사") {
		reason = barrier
	}
	if attempted {
		reason += " · 기존 실행 이력 · 동일 명령 반복 금지, 대안 검토"
	}
	return reason
}
