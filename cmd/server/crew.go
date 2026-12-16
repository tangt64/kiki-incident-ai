package main

import (
	"context"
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

type inferenceBudget struct {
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
func (s *llmSettings) acquire(ctx context.Context, role string, low bool) (context.Context, func(), error) {
	s.mu.Lock()
	b := &s.budget
	if b.slots == nil {
		n := crewLimit()
		b.slots = make(chan struct{}, n)
		b.delayed = map[string]int{}
		b.calls = map[string]int{}
		b.tokens = map[string]int{}
	}
	b.waiting++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); b.waiting--; s.mu.Unlock() }()
	delayed := false
	for {
		if ctx.Err() != nil {
			return ctx, nil, ctx.Err()
		}
		select {
		case b.slots <- struct{}{}:
		case <-ctx.Done():
			return ctx, nil, ctx.Err()
		}
		s.mu.Lock()
		gpu := s.health.GPU
		age := time.Duration(-1)
		if gpu != nil {
			age = time.Since(gpu.At)
		}
		hot := low && age >= 0 && age < 45*time.Second && (gpu.Percent >= 90 || gpu.Total > 0 && gpu.Used*100 >= gpu.Total*96)
		if hot || ctx.Err() != nil {
			<-b.slots
			if !delayed {
				b.delayed[role]++
				delayed = true
			}
			s.mu.Unlock()
			if ctx.Err() != nil {
				return ctx, nil, ctx.Err()
			}
			select {
			case <-ctx.Done():
				return ctx, nil, ctx.Err()
			case <-time.After(time.Second):
				continue
			}
		}
		b.calls[role]++
		b.peak = max(b.peak, len(b.slots))
		s.mu.Unlock()
		return investigator.WithUsage(ctx, func(n int) { s.mu.Lock(); b.tokens[role] += n; s.mu.Unlock() }), func() { <-b.slots }, nil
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
	view := map[string]any{"events": events, "activity": a, "discussion": c.activities.discussionStatuses(), "gpu": s.health.GPU, "active": len(b.slots), "limit": max(cap(b.slots), crewLimit()), "waiting": b.waiting, "peak": b.peak, "deferred": clone(b.delayed), "calls": clone(b.calls), "tokens": clone(b.tokens)}
	s.mu.RUnlock()
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, view)
}
