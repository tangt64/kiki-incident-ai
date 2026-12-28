package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestCrewDiscussionIdentity(t *testing.T) {
	reg := &agentActivityRegistry{}
	speak, end := reg.beginDiscussion("incident-a", []string{"observer", "proposer"})
	defer end()
	speak("observer")
	s := reg.discussionStatuses()
	if len(s) != 1 || s[0].IncidentID != "incident-a" || s[0].Speaker != "observer" {
		t.Fatalf("토론 대상 누락: %+v", s)
	}
	first := core.AgentMessage{Role: "observer", Source: "llm", RoundID: "r1", IncidentID: "incident-a", ContextHash: "signal"}
	second := first
	second.Role = "proposer"
	last := first
	last.Role = "auditor"
	messages := []core.AgentMessage{first, second, last}
	for i, want := range []string{"proposer", "auditor", ""} {
		if got := discussionRecipient(messages, i); got != want {
			t.Errorf("인계 %d: %q, 기대 %q", i, got, want)
		}
	}
	for _, change := range []func(*core.AgentMessage){
		func(m *core.AgentMessage) { m.IncidentID = "incident-b" },
		func(m *core.AgentMessage) { m.RoundID = "r2" },
		func(m *core.AgentMessage) { m.ContextHash = "different" },
		func(m *core.AgentMessage) { m.Source = "rules" },
		func(m *core.AgentMessage) { m.Role = "executor" },
	} {
		other := second
		change(&other)
		if discussionRecipient([]core.AgentMessage{first, other}, 0) != "" {
			t.Fatal("별도 발언을 인계로 연결했습니다")
		}
	}
}

func TestCrewDaybreakAlert(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/events.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"observer", "daybreak"} {
		_, err := store.AddAgentMessage(core.AgentMessage{Role: role, Source: "security", Text: "보안 검사 결과 확인"})
		if err != nil {
			t.Fatal(err)
		}
	}
	c := &conversationCoordinator{store: store, llm: &llmSettings{}}
	w := httptest.NewRecorder()
	c.crewFeed(w)
	var data struct{ Events []crewEvent }
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data.Events) != 1 {
		t.Fatalf("보안 알림 수집 실패: %v, %v", err, data.Events)
	}
	alert := data.Events[0]
	if alert.Role != "daybreak" || alert.State != "security" || alert.Next != "" {
		t.Fatalf("보안 알림이 인계로 표시됨: %+v", alert)
	}
}

func TestCrewLimits(t *testing.T) {
	t.Setenv("INCIDENT_AGENT_PARALLEL", "1")
	s := &llmSettings{}
	ctx := context.Background()
	_, release, err := s.acquire(ctx, "observer", false)
	if err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, _, err = s.acquire(wait, "observer", false); err == nil {
		t.Fatal("duplicate permit")
	}
	release()
	s.health.GPU = &gpuSample{Percent: 96, At: time.Now()}
	wait2, cancel2 := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel2()
	if _, _, err = s.acquire(wait2, "proposer", true); err == nil {
		t.Fatal("GPU pressure")
	}
	_, release, err = s.acquire(ctx, "investigator", false)
	if err != nil {
		t.Fatal(err)
	}
	release()
	s.health.GPU.At = time.Now().Add(-time.Minute)
	_, release, err = s.acquire(ctx, "proposer", true)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if s.budget.waiting != 0 || s.budget.peak != 1 || s.budget.delayed["proposer"] != 1 {
		t.Fatal(s.budget)
	}
}
func TestCrewConcurrentFeed(t *testing.T) {
	c := &conversationCoordinator{llm: &llmSettings{}}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 110; j++ {
				c.hand("test", "observer", "auditor", "hold", "인계", time.Time{})
				if j%30 == 0 {
					c.crewFeed(httptest.NewRecorder())
				}
			}
		}()
	}
	wg.Wait()
	mux := http.NewServeMux()
	registerAgentFeed(mux, nil, nil, c)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/agent/feed?view=crew", nil))
	var data struct{ Events []crewEvent }
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Events) != 400 || data.Events[399].Seq != 440 {
		t.Fatal(w.Code)
	}
}
func TestCrewMeter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"usage":{"total_tokens":23},"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()
	s := &llmSettings{}
	ctx, done, _ := s.acquire(context.Background(), "observer", true)
	defer done()
	_, err := (investigator.Client{Endpoint: srv.URL + "/v1/chat/completions", Model: "local"}).Ask(ctx, "test", "facts", nil)
	if err != nil || s.budget.tokens["observer"] != 23 {
		t.Fatal(err, s.budget.tokens)
	}
}
func TestWarmGPUCapsParallelInference(t *testing.T) {
	t.Setenv("INCIDENT_AGENT_PARALLEL", "3")
	for _, sample := range []*gpuSample{{Percent: 81}, {Used: 91, Total: 100}} {
		s := &llmSettings{}
		sample.At = time.Now()
		s.health.GPU = sample
		_, release, err := s.acquire(context.Background(), "observer", true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		_, _, err = s.acquire(ctx, "investigator", false)
		cancel()
		release()
		if err != context.DeadlineExceeded {
			t.Fatal("expected serial inference under elevated GPU load", err)
		}
	}
}
