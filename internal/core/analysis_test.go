package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLateAnalysisKeepsCurrentObservationAndIncidentState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := Open(path)
	s.RegisterNode("node", "192.0.2.10")
	old, _ := s.SaveInspection(NodeInspection{Host: "node", At: time.Now(), Status: "critical", Summary: "old", Analysis: "old"})
	job, err := s.QueueAnalysis(AnalysisJob{Key: "node:node", Kind: "node", Host: "node", ObservationID: old.ID, InputVersion: old.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.StartAnalysis(job.ID)
	latest, _ := s.SaveInspection(NodeInspection{Host: "node", At: time.Now().Add(time.Second), Status: "normal", Summary: "fresh", Analysis: "fresh"})
	if err = s.FinishAnalysis(job.ID, "succeeded", AnalysisResult{Text: "old model diagnosis"}, "", true); err != nil {
		t.Fatal(err)
	}
	checks := s.Inspections("node", 10)
	if checks[0].ID != latest.ID || checks[0].Status != "normal" || checks[0].Analysis != "fresh" || checks[0].AIUsed {
		t.Fatal(checks)
	}
	if got, _ := s.LatestAnalysis("node:node"); got.State != "stale" {
		t.Fatal(got)
	}
	if len(s.List()) != 0 {
		t.Fatal("analysis created or authorized an incident")
	}
	reopened, err := Open(path)
	if err != nil || len(reopened.AnalysisJobs(10)) != 1 {
		t.Fatal(err)
	}
}
func TestAnalysisUpdatesOnlyItsSnapshotAndIgnoresRemovedNodes(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	check, _ := s.SaveInspection(NodeInspection{Host: "node", At: time.Now(), Status: "warning"})
	job, _ := s.QueueAnalysis(AnalysisJob{Key: "node:node", Kind: "node", Host: "node", ObservationID: check.ID, InputVersion: check.ID, Model: "test-local"})
	if err := s.FinishAnalysis(job.ID, "succeeded", AnalysisResult{Text: "evidence-based diagnosis"}, "", true); err != nil {
		t.Fatal(err)
	}
	v := s.Inspections("node", 1)[0]
	if v.Status != "warning" || !v.AIUsed || v.AnalysisObservationID != check.ID || v.AnalysisState != "succeeded" {
		t.Fatal(v)
	}
	job, _ = s.QueueAnalysis(AnalysisJob{Key: "node:node", Kind: "node", Host: "node", ObservationID: check.ID, InputVersion: "new"})
	if err := s.RemoveNode("node"); err != nil {
		t.Fatal(err)
	}
	s.FinishAnalysis(job.ID, "succeeded", AnalysisResult{Text: "removed node"}, "", true)
	if v, _ := s.LatestAnalysis("node:node"); v.State != "stale" {
		t.Fatal(v)
	}
}
