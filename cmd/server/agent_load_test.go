package main

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestScheduledDiscussionBudget(t *testing.T) {
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("node", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	q := testAnalysisQueue(t, s)
	var calls atomic.Int32
	c := &conversationCoordinator{store: s, analysisQueue: q, respond: func(ctx context.Context, role, facts, prior string) (string, error) {
		calls.Add(1)
		return "점검 근거 검토", nil
	}}
	run := func(trigger, status string, cpu float64) {
		check, err := s.SaveInspection(core.NodeInspection{Host: "node", At: time.Now(), Status: status, Trigger: trigger, Summary: fmt.Sprintf("CPU %.1f%%", cpu), Metrics: map[string]float64{"cpu_percent": cpu}})
		if err != nil {
			t.Fatal(err)
		}
		c.round(context.Background(), trigger, []core.NodeInspection{check})
		waitAnalysis(t, q)
	}
	for i := 0; i < 5; i++ {
		run("scheduled", "normal", 20+float64(i))
	}
	if n := calls.Swap(0); n != 0 {
		t.Errorf("five normal rounds: %d calls", n)
	}
	for i := 0; i < 5; i++ {
		run("scheduled", "warning", 91+float64(i))
	}
	if n := calls.Swap(0); n != 3 {
		t.Errorf("five same warning rounds: %d calls", n)
	}
	run("scheduled", "critical", 97)
	if n := calls.Swap(0); n != 3 {
		t.Errorf("escalation: %d calls", n)
	}
	run("manual", "normal", 22)
	if n := calls.Load(); n != 3 {
		t.Fatalf("manual: %d calls", n)
	}
}

func TestDiscussionStopsWhenEvidenceChangesBetweenRoles(t *testing.T) {
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	q := testAnalysisQueue(t, s)
	v := core.NodeInspection{Host: "n", At: time.Now(), Status: "critical", Trigger: "scheduled"}
	check, err := s.SaveInspection(v)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	c := &conversationCoordinator{store: s, analysisQueue: q, respond: func(context.Context, string, string, string) (string, error) {
		calls.Add(1)
		v.Status = "normal"
		if _, err := s.SaveInspection(v); err != nil {
			return "", err
		}
		return "previous opinion", nil
	}}
	c.discuss(context.Background(), "scheduled", []core.NodeInspection{check}, core.Incident{}, remediationPlan{}, nil)
	waitAnalysis(t, q)
	job, ok := s.LatestAnalysis("discussion:fleet")
	if !ok || job.State != "stale" || calls.Load() != 1 || len(s.RecentAgentMessages(10)) != 0 {
		t.Fatal(job.State, calls.Load())
	}
}
