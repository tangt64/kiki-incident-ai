package main

import (
	"context"
	"testing"
	"time"
)

func TestOfficePriority(t *testing.T) {
	t.Setenv("INCIDENT_AGENT_PARALLEL", "1")
	s := &llmSettings{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, done, _ := s.acquire(ctx, "first", false)
	received := make(chan string, 2)
	for i, name := range []string{"scheduled", "operator"} {
		go func(n string) {
			_, release, e := s.acquire(ctx, n, n == "scheduled")
			if e == nil {
				received <- n
				release()
				release()
			}
		}(name)
		for {
			s.mu.RLock()
			count := s.budget.waiting
			s.mu.RUnlock()
			if count == i+1 {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("waiting")
			}
			time.Sleep(time.Millisecond)
		}
	}
	done()
	for _, want := range []string{"operator", "scheduled"} {
		select {
		case got := <-received:
			if got != want {
				t.Fatal(got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
func TestOfficeGPURelease(t *testing.T) {
	s := &llmSettings{}
	s.health.GPU = &gpuSample{Percent: 50, Used: 97, Total: 100, At: time.Now()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		time.Sleep(50 * time.Millisecond)
		s.mu.Lock()
		s.health.GPU = nil
		if s.budget.wake != nil {
			s.budget.notify()
		}
		s.mu.Unlock()
	}()
	_, release, e := s.acquire(ctx, "analysis", true)
	if e != nil {
		t.Fatal(e)
	}
	release()
	if s.budget.delayed["analysis"] != 1 || s.budget.waiting != 0 {
		t.Fatal("delay accounting")
	}
}
