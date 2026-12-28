package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDiscussionContinuityChecksEverySampleAndHost(t *testing.T) {
	for _, sc := range []string{"stable", "manual-source", "unrelated", "address", "changed-back", "unit", "threshold", "manual", "expired", "unbound", "missing", "self-observation", "journal", "prior-config"} {
		t.Run(sc, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			save := func(v NodeInspection) NodeInspection {
				saved, e := s.SaveInspection(v)
				if e != nil {
					t.Fatal(e)
				}
				return saved
			}
			job := AnalysisJob{Kind: "discussion", Key: "discussion:fleet", SignalVersion: "scheduled", InputVersion: "test", ConfigVersion: "v1"}
			var last NodeInspection
			for _, host := range []string{"one", "two", "three"} {
				if _, e := s.RegisterNode(host, host+".example.org"); e != nil {
					t.Fatal(e)
				}
				v := NodeInspection{Host: host, Status: "critical", SystemdKnown: true, Trigger: "scheduled", At: time.Now().Add(-time.Minute), Metrics: map[string]float64{"cpu_percent": 20}, Evidence: []Evidence{{Source: "systemd", Message: "app.service failed"}}}
				v.BindAnalysisTarget(host + ".example.org")
				if host == "two" {
					if sc == "manual-source" {
						v.Trigger = "manual"
					}
					if sc == "expired" {
						v.At = time.Now().Add(-6 * time.Minute)
					}
					if sc == "unbound" {
						v.AnalysisTarget = ""
					}
					last = v
				}
				check := save(v)
				if host != "three" {
					job.Observations = append(job.Observations, ObservationRef{host, check.ID})
				}
			}
			last.At = time.Now()
			last.Trigger = "scheduled"
			last.Metrics = map[string]float64{"cpu_percent": 22}
			switch sc {
			case "address":
				if _, err := s.UpdateNodeAddress("two", "other.example.org"); err != nil {
					t.Fatal(err)
				}
			case "changed-back":
				last.Status = "normal"
				save(last)
				last.Status = "critical"
			case "unit":
				last.ServiceState = "normal"
			case "threshold":
				last.Metrics["cpu_percent"] = 91
			case "manual":
				last.Trigger = "manual"
			case "missing":
				job.Observations[1].ID = "gone"
			case "self-observation":
				last.Evidence = append(last.Evidence, Evidence{Source: "autopilot-ssh", Message: SSHFailureObservation})
			case "journal":
				last.Evidence = append(last.Evidence, Evidence{Source: "journal", Message: "permission denied"})
			case "prior-config":
				job.ConfigVersion = ""
			case "unrelated":
				save(NodeInspection{At: time.Now(), Host: "three", Trigger: "manual", Status: "normal"})
			}
			save(last)
			want := sc == "stable" || sc == "unrelated" || sc == "self-observation" || sc == "manual-source"
			if s.AnalysisInputsCurrent(job) != want {
				t.Fatalf("expected current=%v", want)
			}
		})
	}
}

func TestDiscussionIncidentChangeAtCommit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	s.RegisterNode("node", "192.0.2.1")
	observe := func(message string) Incident {
		v, e := s.RecordServiceFailure("node", "app.service", Evidence{Source: "systemd", Time: time.Now(), Message: message})
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	i := observe("failed")
	j, e := s.QueueAnalysis(AnalysisJob{Kind: "discussion", Key: "discussion:node", IncidentID: i.ID, Host: i.Host, IncidentSignal: i.DiscussionSignal(), InputVersion: "test"})
	if e != nil {
		t.Fatal(e)
	}
	observe("failed")
	if !s.AnalysisInputsCurrent(j) {
		t.Fatal("identical SSH observation invalidated discussion")
	}
	observe("failed: dependency error")
	if err := s.FinishAnalysis(j.ID, "succeeded", AnalysisResult{Messages: []AgentMessage{{Role: "observer", Text: "old"}}}, "", true); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.LatestAnalysis(j.Key); v.State != "stale" || len(s.RecentAgentMessages(2)) != 0 {
		t.Fatal("published superseded facts")
	}
}
