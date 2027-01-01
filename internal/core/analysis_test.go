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

func TestScheduledSignalContinuity(t *testing.T) {
	for _, scenario := range []string{"same", "waiting", "expired", "error", "address", "manual", "service", "changed-back", "threshold", "config"} {
		t.Run(scenario, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			s.RegisterNode("node", "192.0.2.10")
			v := NodeInspection{Trigger: "scheduled", Host: "node", At: time.Now(), Status: "normal", Metrics: map[string]float64{"cpu_percent": 12}, Evidence: []Evidence{{Source: "ssh-journal:node", Message: "New session 21"}}}
			if scenario == "waiting" {
				v.At = time.Now().Add(-4 * time.Minute)
			} else if scenario == "expired" {
				v.At = time.Now().Add(-6 * time.Minute)
			}
			v.BindAnalysisTarget("192.0.2.10")
			first, err := s.SaveInspection(v)
			if err != nil {
				t.Fatal(err)
			}
			job, err := s.QueueAnalysis(AnalysisJob{Key: "node:node", Kind: "node", Host: "node", ObservationID: first.ID, InputVersion: first.ID, ConfigVersion: "v1", SignalVersion: first.AnalysisSignal()})
			if err != nil {
				t.Fatal(err)
			}
			s.StartAnalysis(job.ID)
			v.At = time.Now()
			v.Metrics = map[string]float64{"cpu_percent": 18}
			v.Evidence = []Evidence{{Source: "ssh-journal:node", Message: "New session 27"}}
			switch scenario {
			case "address":
				if _, err = s.UpdateNodeAddress("node", "192.0.2.11"); err != nil {
					t.Fatal(err)
				}
			case "manual":
				v.Trigger = "manual"
			case "service":
				v.Evidence = append(v.Evidence, Evidence{Source: "service-observation", Message: "function=failed"})
			case "threshold":
				v.Metrics["cpu_percent"] = 92
			case "error":
				v.Evidence[0].Message = "storage error"
			case "changed-back":
				v.Status = "critical"
				s.SaveInspection(v)
				v.Status = "normal"
			}
			if _, err = s.SaveInspection(v); err != nil {
				t.Fatal(err)
			}
			if err = s.FinishAnalysis(job.ID, "succeeded", AnalysisResult{Text: "ok"}, "", scenario != "config"); err != nil {
				t.Fatal(err)
			}
			got := s.Inspections("node", 1)[0]
			if got.AIUsed != (scenario == "same" || scenario == "waiting") || got.Metrics["cpu_percent"] != v.Metrics["cpu_percent"] {
				t.Fatal(got)
			}
		})
	}
}

func TestLokiRotationPreservesScheduledAnalysis(t *testing.T) {
	v := NodeInspection{Host: "node", Evidence: []Evidence{{Source: "loki", Message: "GET /health 200 request A"}}}
	before := v.AnalysisSignal()
	v.Evidence[0].Message = "GET /health 200 request B"
	if v.AnalysisSignal() != before {
		t.Fatal("routine traffic invalidated analysis")
	}
	for _, msg := range []string{"error in API", "warn disk pressure", "slow-api detected", "HTTP/1.1\" 503"} {
		v.Evidence[0].Message = msg
		if v.AnalysisSignal() == before {
			t.Fatalf("missed %q", msg)
		}
	}
}

func TestLongDiscussionRequiresFreshContinuousObservations(t *testing.T) {
	for _, scenario := range []string{"continuous", "gap", "expired", "drift", "manual", "silent"} {
		t.Run(scenario, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			s.RegisterNode("node", "192.0.2.10")
			now := time.Now()
			var ref ObservationRef
			for n := 6; n >= 0; n-- {
				if scenario == "gap" && n == 3 || scenario == "silent" && n < 2 {
					continue
				}
				v := NodeInspection{Trigger: "scheduled", Host: "node", At: now.Add(-time.Duration(n) * time.Minute), Status: "critical"}
				v.BindAnalysisTarget("192.0.2.10")
				if n == 3 && scenario == "drift" {
					v.Status = "normal"
				}
				if n == 2 && scenario == "manual" {
					v.Trigger = "manual"
				}
				if scenario == "expired" {
					v.At = v.At.Add(-80 * time.Second)
				}
				saved, err := s.SaveInspection(v)
				if err != nil {
					t.Fatal(err)
				}
				if n == 6 {
					ref = ObservationRef{Host: v.Host, ID: saved.ID}
				}
			}
			job := AnalysisJob{Kind: "discussion", Host: "node", ConfigVersion: "v", SignalVersion: "s", Observations: []ObservationRef{ref}}
			if s.AnalysisInputsCurrent(job) != (scenario == "continuous") {
				t.Fatal(scenario)
			}
		})
	}
}
