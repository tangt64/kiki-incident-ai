package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBurstParallelDifferentNodesAndSingleAttempt(t *testing.T) {
	c, _, _ := autonomyFixture(t, "autonomous")
	c.automation.value.Burst = true
	c.store.RegisterNode("node2", "127.0.0.2")
	c.store.Ingest(strings.NewReader(`{"_HOSTNAME":"node2","UNIT":"app.service","PRIORITY":"3","MESSAGE":"app.service: Failed with result 'exit-code'."}`), "journal", "node2", 1)
	c.store.Correlate()
	var executing, total atomic.Int32
	barrier := make(chan struct{})
	c.runbooks.invoke = func(ctx context.Context, i core.Incident, step string) ([]byte, error) {
		if step == "list" {
			return []byte(fmt.Sprintf(" hosts (1):\n %s\n", i.Host)), nil
		}
		if step == "execute" {
			total.Add(1)
			if executing.Add(1) == 2 {
				close(barrier)
			}
			select {
			case <-barrier:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []byte("ok"), nil
	}
	checks := []core.NodeInspection{{Host: "node", At: time.Now(), Status: "critical"}, {Host: "node2", At: time.Now(), Status: "critical"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.round(ctx, "test", checks)
	if total.Load() != 2 {
		t.Fatalf("burst executions=%d", total.Load())
	}
	for _, i := range c.store.List() {
		if i.Status != "resolved" {
			t.Fatalf("not verified: %s", i.Host)
		}
	}
	c.round(ctx, "test", checks)
	if total.Load() != 2 {
		t.Fatal("repeat execution")
	}
}
func TestBurstGoalUnknownDoesNotReportZero(t *testing.T) {
	c, _, _ := autonomyFixture(t, "autonomous")
	p := c.automation.get()
	p.Burst = true
	g := autopilotGoal(c.store, p, nil)
	if g["fault_percent"] != nil || g["state"] == "target_reached" {
		t.Fatal(g)
	}
	c.store.SaveInspection(core.NodeInspection{Host: "node", At: time.Now(), Status: "normal"})
	g = autopilotGoal(c.store, p, nil)
	if g["state"] != "target_reached" {
		t.Fatal(g)
	}
	c.store.RegisterNode("unseen", "127.0.0.2")
	g = autopilotGoal(c.store, p, nil)
	if g["state"] == "target_reached" || g["unknown_nodes"] != 1 {
		t.Fatal(g)
	}
	p.Paused = true
	g = autopilotGoal(c.store, p, []autopilotActivity{{Host: "node"}})
	if g["state"] != "off" {
		t.Fatal(g)
	}
}
func TestChaosCycleCreatesGeneratesExecutesAndVerifies(t *testing.T) {
	c, _, _ := autonomyFixture(t, "autonomous")
	c.analysisQueue = testAnalysisQueue(t, c.store)
	c.activities = &agentActivityRegistry{store: c.store}
	c.respond = func(_ context.Context, role, facts, prior string) (string, error) {
		return role + " 전용 시험 장애 확인", nil
	}
	d := &chaosDemo{runner: c.runbooks, crew: c, discuss: true}
	d.remote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "is-failed") {
			return []byte("failed\n"), nil
		}
		return nil, nil
	}
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "systemctl" {
			return []byte("unknown\n"), fmt.Errorf("exit status 1")
		}
		return []byte("training journal"), nil
	}
	if err := d.cycle(context.Background(), "node", "demo-admin"); err != nil {
		t.Fatal(err)
	}
	if d.discussion != "succeeded" {
		t.Fatal(d.status())
	}
	if len(c.crew.entries) < 4 || c.crew.entries[len(c.crew.entries)-1].State != "resolved" {
		t.Fatal(c.crew.entries)
	}
	var demo core.Incident
	for _, i := range c.store.List() {
		if i.Unit == liveDemoUnit {
			demo = i
		}
	}
	if demo.Status != "resolved" || demo.ApprovedBy != "demo-admin" {
		t.Fatalf("%+v", demo)
	}
	tasks := c.store.GeneratedTasks()
	if len(tasks) != 1 || tasks[0].Verification == nil || !tasks[0].Verification.Recovered || len(tasks[0].Runs) != 2 {
		t.Fatalf("%+v", tasks)
	}
}

func TestChaosDiscussionKeepsOnlyExactRepeat(t *testing.T) {
	i := core.Incident{Unit: liveDemoUnit, Evidence: []core.Evidence{{Source: "demo-live", Message: liveDemoUnit + ": failed 상태 확인"}}}
	first := i.DiscussionSignal()
	i.Evidence = append(i.Evidence, core.Evidence{Source: "systemd", Severity: "critical", Message: "실패한 서비스: " + liveDemoUnit + " loaded failed failed /usr/bin/false"})
	if i.DiscussionSignal() != first {
		t.Fatal("same transient failure invalidated discussion")
	}
	i.Evidence[1].Message += " other"
	if i.DiscussionSignal() == first {
		t.Fatal("new signal ignored")
	}
	i.Evidence[0].Source = "journal"
	i.Evidence[1].Message = strings.TrimSuffix(i.Evidence[1].Message, " other")
	both := i.DiscussionSignal()
	i.Evidence = i.Evidence[:1]
	if i.DiscussionSignal() == both {
		t.Fatal("non-lab evidence ignored")
	}
}
