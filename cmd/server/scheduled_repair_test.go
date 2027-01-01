package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func scheduledFailure(t *testing.T, c *conversationCoordinator) core.NodeInspection {
	t.Helper()
	now := time.Now().UTC()
	e := core.Evidence{Time: now, Source: "systemd", Message: "실패한 서비스: app.service loaded failed failed application"}
	v := core.NodeInspection{Host: "node", At: now, Status: "critical", SystemdKnown: true, Trigger: "scheduled", Evidence: []core.Evidence{e}}
	v.BindAnalysisTarget("127.0.0.1")
	check, err := c.store.SaveInspection(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.store.RecordServiceFailure("node", "app.service", e); err != nil {
		t.Fatal(err)
	}
	c.round(context.Background(), "scheduled", []core.NodeInspection{check})
	deadline := time.Now().Add(4 * time.Second)
	for c.sweep.snapshot().Running {
		if time.Now().After(deadline) {
			t.Fatal("scheduled sweep blocked")
		}
		time.Sleep(time.Millisecond)
	}
	return check
}

func TestScheduledRepeatedSSHFailureDiscussionThenOneRecovery(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	c.sweep = &recoverySweep{ctx: context.Background()}
	c.analysisQueue = testAnalysisQueue(t, c.store)
	start, release := make(chan struct{}, 1), make(chan struct{})
	var calls atomic.Int32
	c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
		calls.Add(1)
		if role == "observer" {
			start <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return role + " 의견", nil
	}
	scheduledFailure(t, c)
	select {
	case <-start:
	case <-time.After(2 * time.Second):
		t.Fatal("no discussion")
	}
	scheduledFailure(t, c)
	if *count != 0 {
		t.Fatal("premature execution")
	}
	close(release)
	waitAnalysis(t, c.analysisQueue)
	job, _ := c.store.LatestAnalysis("discussion:node")
	if job.State != "succeeded" || len(job.Messages) != 3 || calls.Load() != 3 {
		t.Fatal(job.State, job.Error, calls.Load())
	}
	scheduledFailure(t, c)
	waitAnalysis(t, c.analysisQueue)
	live, _ := c.store.Get(id)
	if *count != 1 || live.Status != "resolved" || core.RAGKnowledgeIndex(live) < 0 || c.sweep.snapshot().Rows[id].Stage != "closed" || calls.Load() != 3 {
		t.Fatal(*count, live.Status, c.sweep.snapshot(), calls.Load())
	}
}

func TestScheduledReassessmentAuthorizationAndFallback(t *testing.T) {
	for _, mode := range []string{"manual-review", "automatic", "observe", "disabled", "paused", "autonomous", "model-failure", "new-evidence", "busy"} {
		t.Run(mode, func(t *testing.T) {
			c, id, count := autonomyFixture(t, "autonomous")
			c.sweep = &recoverySweep{ctx: context.Background()}
			switch mode {
			case "automatic", "observe":
				c.automation.value.Mode = mode
			case "disabled":
				c.automation.value.Enabled = false
			case "paused":
				c.automation.value.Paused = true
			case "manual-review":
				c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", At: time.Now(), Status: "critical", Trigger: "scheduled"}})
				if *count != 0 {
					t.Fatal("review executed")
				}
				return
			case "busy":
				c.sweep.state.Running = true
				c.round(context.Background(), "scheduled", nil)
				if *count != 0 {
					t.Fatal("overlapping round executed")
				}
				return
			case "model-failure":
				c.analysisQueue = testAnalysisQueue(t, c.store)
				c.respond = func(context.Context, string, string, string) (string, error) { return "", context.DeadlineExceeded }
			case "new-evidence":
				c.sweepPass(context.Background(), c.automation.get(), "all", nil)
				_, err := c.store.RecordServiceFailure("node", "app.service", core.Evidence{Source: "systemd", Time: time.Now().UTC(), Message: "dependency failed"})
				if err != nil {
					t.Fatal(err)
				}
				live, _ := c.store.Get(id)
				if c.sweep.guard(live) == "" {
					t.Fatal("old review reused")
				}
			}
			scheduledFailure(t, c)
			if mode == "model-failure" {
				waitAnalysis(t, c.analysisQueue)
				if *count == 0 {
					scheduledFailure(t, c)
				}
			}
			want := 0
			if mode == "autonomous" || mode == "model-failure" {
				want = 1
			}
			if *count != want {
				t.Fatal(*count, want)
			}
		})
	}
}

func TestScheduledConsultationDeadlineAndPause(t *testing.T) {
	for _, pause := range []bool{true, false} {
		c, id, count := autonomyFixture(t, "autonomous")
		c.sweep = &recoverySweep{ctx: context.Background()}
		c.analysisQueue = testAnalysisQueue(t, c.store)
		started, release := make(chan struct{}, 1), make(chan struct{})
		c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
			if role == "observer" {
				started <- struct{}{}
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-release:
				}
			}
			return "검토", nil
		}
		scheduledFailure(t, c)
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("discussion missing")
		}
		original, ok := c.store.LatestAnalysis("discussion:node")
		if !ok || original.State != "running" {
			t.Fatal("expected active incident discussion")
		}
		c.sweep.mu.Lock()
		c.sweep.consulting[id] = time.Now().Add(-250 * time.Second)
		c.sweep.mu.Unlock()
		item, _ := c.store.Get(id)
		if !c.awaitScheduledAdvice(item, []core.NodeInspection{{Trigger: "scheduled"}}) {
			t.Fatal("running discussion interrupted before proof expiry")
		}
		c.sweep.mu.Lock()
		c.sweep.consulting[id] = time.Now().Add(-5 * time.Minute)
		c.sweep.mu.Unlock()
		if pause {
			p := c.automation.get()
			p.PolicyVersion = "paused"
			p.Paused = true
			if err := c.automation.save(p); err != nil {
				t.Fatal(err)
			}
		}
		scheduledFailure(t, c)
		close(release)
		waitAnalysis(t, c.analysisQueue)
		if pause && *count != 0 || !pause && *count != 1 {
			t.Fatal(pause, *count)
		}
		// 일시정지 중에도 관찰은 계속되므로 변경 전 토론의 작업 ID만 확인한다.
		for _, m := range c.store.RecentAgentMessages(100) {
			if m.Source == "llm" && m.AnalysisJobID == original.ID {
				t.Fatal("obsolete advice unexpectedly published")
			}
		}
		for _, j := range c.store.AnalysisJobs(20) {
			if j.ID == original.ID && j.State != "stale" {
				t.Fatal("previous discussion was not invalidated", j.State)
			}
		}
	}
}
