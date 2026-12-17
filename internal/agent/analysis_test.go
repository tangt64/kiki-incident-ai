package agent

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
)

func TestBlockedModelDoesNotDelayObservationOrAfterRun(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("remote", "192.0.2.10")
	q, err := analysis.New(context.Background(), s, analysis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	m := &Manager{Store: s, AnalysisQueue: q, Model: "local", ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{SystemdKnown: true, Metrics: map[string]float64{"up": 1}, Evidence: []core.Evidence{{Time: time.Now(), Source: "test", Message: "observed"}}}
	}, Analyze: func(ctx context.Context, _ core.Incident) (string, error) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "diagnosis", nil
	}}
	after := 0
	m.AfterRun = func(context.Context, string, []core.NodeInspection) { after++ }
	if err = m.RunOnce(context.Background(), "scheduled"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	if err = m.RunOnce(context.Background(), "scheduled"); err != nil {
		t.Fatal(err)
	}
	if after != 2 || len(s.Inspections("remote", 10)) != 2 || m.Status().Running {
		t.Fatal("model blocked observation", after, m.Status())
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Errorf("same pending node analyzed %d times", calls.Load())
	}
	if jobs := s.AnalysisJobs(10); len(jobs) < 1 || jobs[len(jobs)-1].State != "succeeded" {
		t.Fatal(jobs)
	}
	rows := s.Inspections("remote", 2)
	if rows[0].AnalysisState != "reused" || rows[0].AnalysisObservationID != rows[1].ID || !rows[0].AIUsed || rows[1].AnalysisState != "succeeded" {
		t.Fatal(rows)
	}
}

func TestNodeAnalysisCapturesModelAndRejectsSettingsChange(t *testing.T) {
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("remote", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	q, err := analysis.New(context.Background(), s, analysis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	var version atomic.Value
	version.Store("old-model")
	started, release := make(chan struct{}), make(chan struct{})
	m := &Manager{Store: s, AnalysisQueue: q, ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{SystemdKnown: true, Evidence: []core.Evidence{{Time: time.Now(), Source: "test", Message: "observed"}}}
	}}
	m.AnalyzerSnapshot = func() Analyzer {
		captured := version.Load().(string)
		return Analyzer{Model: captured, Version: captured, Analyze: func(ctx context.Context, _ core.Incident) (string, error) {
			if captured == "old-model" {
				close(started)
				select {
				case <-release:
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
			return captured + " diagnosis", nil
		}}
	}
	if _, err = m.InspectNode(context.Background(), "remote"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start")
	}
	version.Store("new-model")
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if job, _ := s.LatestAnalysis("node:remote"); job.State != "stale" || job.Model != "old-model" {
		t.Fatal(job)
	}
	if s.Inspections("remote", 1)[0].AIUsed {
		t.Fatal("old settings published")
	}
	if _, err = m.InspectNode(context.Background(), "remote"); err != nil {
		t.Fatal(err)
	}
	if err = q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if check := s.Inspections("remote", 1)[0]; !check.AIUsed || check.Model != "new-model" || check.Analysis != "new-model diagnosis" {
		t.Fatal(check)
	}
	if !m.Status().AIConfigured {
		t.Fatal("snapshot analyzer reported unconfigured")
	}
}

func TestPeriodicAnalysisReactsToChangedSignalAndManualReview(t *testing.T) {
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("node", "192.0.2.4"); err != nil {
		t.Fatal(err)
	}
	q, err := analysis.New(context.Background(), s, analysis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	var calls atomic.Int32
	cpu, disk := 91., 43.
	m := &Manager{Store: s, AnalysisQueue: q, Model: "local", AIInterval: time.Hour,
		ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
			return NodeObservation{Metrics: map[string]float64{"cpu_percent": cpu, "disk_percent": disk}, Evidence: []core.Evidence{{Source: "prometheus", Message: "metric", Time: time.Now()}}}
		}, Analyze: func(context.Context, core.Incident) (string, error) { calls.Add(1); return "model result", nil }}
	run := func(trigger string, want int32) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.RunOnce(ctx, trigger); err != nil {
			t.Fatal(err)
		}
		if err := q.WaitIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != want {
			t.Fatalf("calls=%d want %d", calls.Load(), want)
		}
	}
	run("scheduled", 1)
	cpu = 92
	run("scheduled", 1)
	cpu, disk = 25, 94
	run("scheduled", 2)
	run("manual", 3)
	m.AIInterval = time.Nanosecond
	run("scheduled", 4)
}
