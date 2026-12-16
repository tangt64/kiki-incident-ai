package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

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
