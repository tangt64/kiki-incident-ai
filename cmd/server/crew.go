package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"os"
	"strconv"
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
	role  string
	low   bool
	since time.Time
}

func gpuPressure(g *gpuSample) bool {
	if g == nil {
		return false
	}
	age := time.Since(g.At)
	return age >= 0 && age < 45*time.Second && (g.Percent >= 90 || g.Total > 0 && g.Used*100 >= g.Total*96)
}

type inferenceBudget struct {
	queue                  []*inferenceWaiter
	wake                   chan struct{}
	slots                  chan struct{}
	waiting, peak          int
	delayed, calls, tokens map[string]int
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
	for _, w := range b.queue {
		if !w.low {
			return w
		}
		if !hot && next == nil {
			next = w
			if time.Since(w.since) > 30*time.Second {
				return w
			}
		}
	}
	return next
}
func (b *inferenceBudget) notify() { close(b.wake); b.wake = make(chan struct{}) }

func (s *llmSettings) acquire(ctx context.Context, role string, low bool) (context.Context, func(), error) {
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
	w := &inferenceWaiter{role, low, time.Now()}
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
		hot := gpuPressure(s.health.GPU)
		if hot && low && !delayed {
			b.delayed[role]++
			delayed = true
		}
		if len(b.slots) < cap(b.slots) && (!hot || len(b.slots) == 0) && b.first(hot) == w {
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
		case <-time.After(time.Second):
		}
		s.mu.Lock()
	}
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
	if c.store != nil {
		for _, msg := range c.store.RecentAgentMessages(32, "") {
			switch msg.Role {
			case "observer", "proposer", "auditor", "executor", "daybreak", "autopilot":
				if msg.Source != "llm" && msg.Source != "rules" && msg.Source != "coordination" && msg.Source != "verification" {
					continue
				}
				events = append(events, crewEvent{At: msg.At, Role: msg.Role, Incident: msg.IncidentID, State: msg.Source, Text: previewText(msg.Text, 260)})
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
	view := map[string]any{"gpu_pressure": gpuPressure(s.health.GPU), "queued_roles": roles, "events": events, "activity": a, "discussion": c.activities.discussionStatuses(), "gpu": s.health.GPU, "active": len(b.slots), "limit": max(cap(b.slots), crewLimit()), "waiting": b.waiting, "peak": b.peak, "deferred": clone(b.delayed), "calls": clone(b.calls), "tokens": clone(b.tokens)}
	s.mu.RUnlock()
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, view)
}
