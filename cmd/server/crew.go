package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type crewEvent struct {
	Seq                               uint64
	At                                time.Time
	Incident, Role, Next, Text, State string
	MS                                int64
}
type crewLog struct {
	mu      sync.Mutex
	seq     uint64
	entries []crewEvent
}

func (c *conversationCoordinator) hand(id, role, next, state, msg string, start time.Time) {
	if c == nil {
		return
	}
	b := &c.crew
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	e := crewEvent{Seq: b.seq, At: time.Now().UTC(), Incident: id, Role: role, Next: next, State: state, Text: msg}
	if !start.IsZero() {
		e.MS = time.Since(start).Milliseconds()
	}
	if len(b.entries) >= 400 {
		copy(b.entries, b.entries[1:])
		b.entries = b.entries[:399]
	}
	b.entries = append(b.entries, e)
}
func (c *conversationCoordinator) confirmCrew(id string) {
	i, ok := c.store.Get(id)
	if !ok || i.Status != "resolved" {
		return
	}
	c.hand(id, "verifier", "curator", "resolved", "정상 복귀 확인 · 종결 기록 확인", time.Time{})
	done := c.activities.begin("curator", "evidence", "검증 지식 등록 확인", nil)
	defer done(nil)
	if core.RAGKnowledgeIndex(i) >= 0 {
		c.hand(id, "curator", "", "saved", "검증 지식 등록 확인", time.Time{})
	}
}

type inferenceWaiter struct {
	role   string
	low    bool
	since  time.Time
	urgent bool
}

func gpuPressure(g *gpuSample) bool {
	if g == nil {
		return false
	}
	age := time.Since(g.At)
	return age >= 0 && age < 45*time.Second && g.Percent >= 90
}

type inferenceBudget struct {
	smooth                                            float64
	sampled                                           time.Time
	waitFailures, modelFailures, elapsedMS, completed int64
	queue                                             []*inferenceWaiter
	wake                                              chan struct{}
	slots                                             chan struct{}
	waiting, peak                                     int
	delayed, calls, tokens                            map[string]int
}

func crewLimit() int {
	n, _ := strconv.Atoi(os.Getenv("INCIDENT_AGENT_PARALLEL"))
	if n < 1 || n > 4 {
		return 1
	}
	return n
}

// 앞선 일반 요청은 순서를 유지한다. 오래 기다린 백그라운드 작업도 여유가 생기면 진행한다.
func (b *inferenceBudget) first(hot bool) *inferenceWaiter {
	var next *inferenceWaiter
	score := -1
	for _, w := range b.queue {
		age := time.Since(w.since)
		if w.low && hot && age < 30*time.Second {
			continue
		}
		rank := 0
		if w.urgent {
			rank = 1
		}
		if !w.low {
			rank = 2
		}
		if age >= 30*time.Second {
			rank = 3
		}
		if rank > score {
			next = w
			score = rank
		}
	}
	return next
}
func (b *inferenceBudget) limit(g *gpuSample) int {
	n := cap(b.slots)
	if n == 0 {
		n = crewLimit()
	}
	if g != nil && time.Since(g.At) >= 0 && time.Since(g.At) < 45*time.Second && (g.Percent >= 80 || b.smooth >= 80 || g.Total > 0 && g.Used*100 >= g.Total*90) {
		return 1
	}
	return n
}
func (b *inferenceBudget) notify() { close(b.wake); b.wake = make(chan struct{}) }

func (s *llmSettings) acquire(ctx context.Context, role string, low bool) (context.Context, func(), error) {
	return s.acquirePriority(ctx, role, low, false)
}
func (s *llmSettings) acquirePriority(ctx context.Context, role string, low, urgent bool) (context.Context, func(), error) {
	s.mu.Lock()
	b := &s.budget
	if b.slots == nil {
		b.slots = make(chan struct{}, crewLimit())
		b.wake = make(chan struct{})
		b.delayed = map[string]int{}
		b.calls = map[string]int{}
		b.tokens = map[string]int{}
	}
	if len(b.queue) >= 64 || low && len(b.queue) >= 56 {
		s.mu.Unlock()
		return ctx, nil, errors.New("추론 요청 대기열이 가득 찼습니다")
	}
	w := &inferenceWaiter{role, low, time.Now(), urgent}
	b.queue = append(b.queue, w)
	b.waiting++
	defer func() {
		for i, item := range b.queue {
			if item == w {
				b.queue = append(b.queue[:i], b.queue[i+1:]...)
				break
			}
		}
		b.waiting--
		b.notify()
		s.mu.Unlock()
	}()
	delayed := false
	for {
		if err := ctx.Err(); err != nil {
			return ctx, nil, err
		}
		g := s.health.GPU
		hot := gpuPressure(g)
		// High VRAM residency alone serializes inference. Debounce concurrent compute briefly.
		if g != nil && time.Since(g.At) >= 0 && time.Since(g.At) < 45*time.Second && g.Total > 0 && g.Used*100 >= g.Total*96 && g.Percent >= 50 && time.Since(w.since) < 250*time.Millisecond {
			hot = true
		}
		if hot && low && !delayed {
			b.delayed[role]++
			delayed = true
		}
		limit := b.limit(g)
		if len(b.slots) < limit && b.first(hot) == w {
			b.slots <- struct{}{}
			b.calls[role]++
			b.peak = max(b.peak, len(b.slots))
			release := sync.OnceFunc(func() { s.mu.Lock(); <-b.slots; b.notify(); s.mu.Unlock() })
			return investigator.WithUsage(ctx, func(n int) { s.mu.Lock(); b.tokens[role] += n; s.mu.Unlock() }), release, nil
		}
		wake := b.wake
		s.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-wake:
		case <-time.After(250 * time.Millisecond):
		}
		s.mu.Lock()
	}
}

// 토론 결과가 저장된 뒤에만 실제 의견을 전달받은 다음 역할을 표시한다.
func discussionRecipient(messages []core.AgentMessage, index int) string {
	m := messages[index]
	if m.Source != "llm" || m.RoundID == "" || m.ContextHash == "" {
		return ""
	}
	next := map[string]string{"observer": "proposer", "proposer": "auditor"}[m.Role]
	if m.Role == "observer" && strings.HasPrefix(m.Text, "재검토 · ") {
		next = "auditor"
	}
	if next == "" {
		return ""
	}
	for _, other := range messages[index+1:] {
		if other.Source == "llm" && m.Role == "proposer" && other.Role == "observer" && strings.HasPrefix(other.Text, "재검토 · ") && other.IncidentID == m.IncidentID && other.RoundID == m.RoundID && other.ContextHash == m.ContextHash {
			return "observer"
		}
		if other.Source == "llm" && other.Role == next && other.IncidentID == m.IncidentID &&
			other.RoundID == m.RoundID && other.ContextHash == m.ContextHash {
			return next
		}
	}
	return ""
}

func (c *conversationCoordinator) crewFeed(w http.ResponseWriter) {
	if c.llm == nil {
		http.Error(w, "에이전트 미설정", 503)
		return
	}
	c.crew.mu.Lock()
	events := append([]crewEvent{}, c.crew.entries...)
	c.crew.mu.Unlock()
	a := c.activities.snapshot()
	for k := range a {
		a[k].Targets = nil
	}
	// 실행기는 별도의 노드 잠금과 대기열을 사용한다. 대상 주소, 인벤토리,
	// 명령 출력과 종료된 실행 이력은 협업 화면으로 전달하지 않는다.
	if c.runbooks != nil && c.runbooks.agentRuntime != nil {
		for _, run := range c.runbooks.agentRuntime.snapshot() {
			if run.State != "running" && run.State != "queued" {
				continue
			}
			action := "승인된 작업 실행 중"
			switch {
			case run.State == "queued":
				action = "다른 작업이 끝날 때까지 노드 잠금 대기"
			case run.Mode == "check" || run.Mode == "inspect":
				action = "대상 상태 점검 중"
			case run.Mode == "install":
				action = "구성 요소 설치 중"
			}
			a = append(a, agentActivity{ID: run.ID, Role: "executor", Mode: "execution", Action: action, State: run.State, StartedAt: run.StartedAt})
		}
	}
	if c.store != nil {
		messages := c.store.RecentAgentMessages(32, "")
		for i, msg := range messages {
			switch msg.Role {
			case "observer", "proposer", "auditor", "executor", "daybreak", "autopilot":
				securityAlert := msg.Role == "daybreak" && msg.Source == "security"
				if !securityAlert && msg.Source != "llm" && msg.Source != "rules" && msg.Source != "coordination" && msg.Source != "verification" {
					continue
				}
				events = append(events, crewEvent{At: msg.At, Role: msg.Role, Incident: msg.IncidentID, State: msg.Source, Text: previewText(msg.Text, 260), Next: discussionRecipient(messages, i)})
			}
		}
	}
	s := c.llm
	s.mu.RLock()
	b := s.budget
	clone := func(src map[string]int) map[string]int {
		d := map[string]int{}
		for k, v := range src {
			d[k] = v
		}
		return d
	}
	roles := map[string]int{}
	for _, w := range b.queue {
		roles[w.role]++
	}
	view := map[string]any{"gpu_pressure": gpuPressure(s.health.GPU), "queued_roles": roles, "events": events, "activity": a, "discussion": c.activities.discussionStatuses(), "gpu": s.health.GPU, "active": len(b.slots), "limit": b.limit(s.health.GPU), "gpu_mean": int(b.smooth + 0.5), "mean_response_ms": b.elapsedMS / max(b.completed, 1), "wait_timeouts": b.waitFailures, "model_timeouts": b.modelFailures, "waiting": b.waiting, "peak": b.peak, "deferred": clone(b.delayed), "calls": clone(b.calls), "tokens": clone(b.tokens)}
	s.mu.RUnlock()
	if c.store != nil {
		for _, j := range c.store.AnalysisJobs(32) {
			if j.Kind != "node" && j.Kind != "discussion" || j.FinishedAt.IsZero() {
				continue
			}
			reason := ""
			switch j.State {
			case "failed":
				reason = "모델 요청 실패"
			case "cancelled":
				reason = "근거 또는 설정 변경으로 실행 취소"
			case "superseded":
				reason = "새 분석 요청으로 교체"
			case "stale":
				reason = "근거·설정 변경 또는 유효기간 경과로 결과 폐기"
			}
			if strings.Contains(j.Error, "추론 대기 시간 초과") {
				reason = "추론 대기 시간 초과"
			} else if strings.Contains(j.Error, "모델 응답 시간 초과") {
				reason = "모델 응답 시간 초과"
			} else if strings.Contains(j.Error, "추론 대기 실패") {
				reason = "추론 대기 실패"
			} else if strings.Contains(j.Error, "deadline exceeded") {
				reason = "분석 시간 초과"
			}
			if j.State == "stale" && reason == "분석 시간 초과" {
				reason += " · 결과 폐기"
			}
			if reason != "" {
				view["analysis_notice"] = map[string]any{"reason": reason, "at": j.FinishedAt, "kind": j.Kind}
			}
			break
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, view)
}
