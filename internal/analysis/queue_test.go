package analysis

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func testQueue(t *testing.T, capacity int) (*Queue, *core.Store) {
	t.Helper()
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	q, err := New(context.Background(), s, Options{Capacity: capacity, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	return q, s
}
func idle(t *testing.T, q *Queue) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
}
func task(key, version string, fn func(context.Context) (core.AnalysisResult, error)) Task {
	return Task{Job: core.AnalysisJob{Key: key, Kind: "discussion", InputVersion: version}, Run: fn}
}
func TestQueueIsBoundedAndLatestPendingRequestWins(t *testing.T) {
	q, s := testQueue(t, 1)
	started, release := make(chan struct{}), make(chan struct{})
	_, err := q.Submit(task("active", "1", func(ctx context.Context) (core.AnalysisResult, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return core.AnalysisResult{}, ctx.Err()
	}))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	called := make(chan string, 2)
	for _, v := range []string{"old", "latest"} {
		version := v
		_, err = q.Submit(task("target", v, func(context.Context) (core.AnalysisResult, error) {
			called <- version
			return core.AnalysisResult{Text: version}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = q.Submit(task("overflow", "1", func(context.Context) (core.AnalysisResult, error) {
		t.Error("overflow executed")
		return core.AnalysisResult{}, nil
	})); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if q.Status().Queued != 1 || q.Status().Rejected != 1 {
		t.Fatal(q.Status())
	}
	close(release)
	idle(t, q)
	if got := <-called; got != "latest" {
		t.Fatal(got)
	}
	select {
	case got := <-called:
		t.Fatal("obsolete work ran", got)
	default:
	}
	jobs := s.AnalysisJobs(20)
	superseded := false
	for _, j := range jobs {
		if j.InputVersion == "old" {
			superseded = j.State == "superseded"
		}
	}
	if !superseded {
		t.Fatal(jobs)
	}
}
func TestInFlightOutputCannotPublishOverNewerRequest(t *testing.T) {
	q, s := testQueue(t, 2)
	started, release := make(chan struct{}), make(chan struct{})
	q.Submit(task("target", "old", func(context.Context) (core.AnalysisResult, error) {
		close(started)
		<-release
		return core.AnalysisResult{Messages: []core.AgentMessage{{Role: "observer", Text: "old"}}}, nil
	}))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	q.Submit(task("target", "new", func(context.Context) (core.AnalysisResult, error) {
		return core.AnalysisResult{Messages: []core.AgentMessage{{Role: "observer", Text: "new"}}}, nil
	}))
	close(release)
	idle(t, q)
	if messages := s.RecentAgentMessages(10); len(messages) != 1 || messages[0].Text != "new" {
		t.Fatal(messages)
	}
	jobs := s.AnalysisJobs(10)
	if len(jobs) != 2 || jobs[1].State != "stale" {
		t.Fatal(jobs)
	}
}
func TestFailureTimeoutCancellationAndSettingsChange(t *testing.T) {
	q, s := testQueue(t, 4)
	timed := task("timeout", "1", func(ctx context.Context) (core.AnalysisResult, error) {
		<-ctx.Done()
		return core.AnalysisResult{}, ctx.Err()
	})
	timed.Timeout = 10 * time.Millisecond
	q.Submit(timed)
	idle(t, q)
	if job, _ := s.LatestAnalysis("timeout"); job.State != "failed" {
		t.Fatal(job)
	}
	stale := task("config", "1", func(context.Context) (core.AnalysisResult, error) {
		return core.AnalysisResult{Text: "obsolete model"}, nil
	})
	stale.Current = func() bool { return false }
	q.Submit(stale)
	idle(t, q)
	if job, _ := s.LatestAnalysis("config"); job.State != "stale" {
		t.Fatal(job)
	}
	started := make(chan struct{})
	q.Submit(task("cancel", "1", func(ctx context.Context) (core.AnalysisResult, error) {
		close(started)
		<-ctx.Done()
		return core.AnalysisResult{}, ctx.Err()
	}))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	q.Close()
	idle(t, q)
	if job, _ := s.LatestAnalysis("cancel"); job.State != "cancelled" {
		t.Fatal(job)
	}
	if _, err := q.Submit(timed); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
func TestStartupInterruptsOldRequestsAndDoesNotReplayHandlers(t *testing.T) {
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.QueueAnalysis(core.AnalysisJob{Key: "old", Kind: "discussion", InputVersion: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.StartAnalysis(job.ID); err != nil {
		t.Fatal(err)
	}
	q, err := New(context.Background(), s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if got, _ := s.LatestAnalysis("old"); got.State != "interrupted" {
		t.Fatal(got)
	}
	if q.Status().Queued != 0 || q.Status().Running != 0 {
		t.Fatal(q.Status())
	}
}

func TestObsoleteQueuedObservationSkipsInference(t *testing.T) {
	q, s := testQueue(t, 2)
	started, release := make(chan struct{}), make(chan struct{})
	if _, err := q.Submit(task("busy", "1", func(ctx context.Context) (core.AnalysisResult, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return core.AnalysisResult{}, ctx.Err()
	})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker not started")
	}
	observation := core.NodeInspection{Host: "test", At: time.Now(), Status: "warning"}
	old, err := s.SaveInspection(observation)
	if err != nil {
		t.Fatal(err)
	}
	work := task("node:test", "1", func(context.Context) (core.AnalysisResult, error) {
		t.Error("obsolete model request")
		return core.AnalysisResult{}, nil
	})
	work.Job.Kind = "node"
	work.Job.Host = old.Host
	work.Job.ObservationID = old.ID
	if _, err = q.Submit(work); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveInspection(observation); err != nil {
		t.Fatal(err)
	}
	close(release)
	idle(t, q)
	if job, _ := s.LatestAnalysis("node:test"); job.State != "stale" {
		t.Fatal(job.State)
	}
}

func TestFreshInspectionRetriesStaleNodeWithoutBypassingSuccessBudget(t *testing.T) {
	q, s := testQueue(t, 2)
	current := false
	work := task("node:test", "", func(context.Context) (core.AnalysisResult, error) {
		return core.AnalysisResult{Text: "verified"}, nil
	})
	work.Job.Kind, work.Job.Host = "node", "test"
	work.MinInterval = time.Minute
	work.Current = func() bool { return current }
	submit := func() core.AnalysisJob {
		t.Helper()
		v, err := s.SaveInspection(core.NodeInspection{Host: "test", At: time.Now(), Status: "warning"})
		if err != nil {
			t.Fatal(err)
		}
		work.Job.SignalVersion, work.Job.ObservationID, work.Job.InputVersion = v.AnalysisSignal(), v.ID, v.ID
		if _, err = q.Submit(work); err != nil {
			t.Fatal(err)
		}
		idle(t, q)
		j, _ := s.LatestAnalysis("node:test")
		return j
	}
	first := submit()
	if first.State != "stale" {
		t.Fatal(first.State)
	}
	current = true
	second := submit()
	if second.State != "succeeded" || second.ID == first.ID || first.SignalVersion != second.SignalVersion {
		t.Fatal(second.State)
	}
	if cached := submit(); cached.ID != second.ID {
		t.Fatal("successful analysis was not reused")
	}
}
