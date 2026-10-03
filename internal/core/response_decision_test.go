package core

import (
	"testing"
	"time"
)

func TestResponseDecisionExpiresAndSurvivesRestart(t *testing.T) {
	path := t.TempDir() + "/data.json"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RegisterNode("node", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s.state.Incidents = []Incident{{ID: "inc-test", Host: "node", Status: "analyzed", LastSeen: now.Add(-time.Minute), Evidence: []Evidence{{Message: "failed"}}}}
	d := ResponseDecision{Need: "unnecessary", Runbook: "none", CheckedAt: now, Address: "192.0.2.10", EvidenceCount: 1}
	v, err := s.SetResponseDecision("inc-test", d)
	if err != nil || v.ResponseDecision.Need != "unnecessary" {
		t.Fatalf("%+v %v", v, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := reopened.Get("inc-test"); v.ResponseDecision.Need != "unnecessary" {
		t.Fatal("decision not persistent")
	}
	s.state.Incidents[0].LastSeen = now.Add(time.Second)
	if v, _ := s.Get("inc-test"); v.ResponseDecision.Need != "investigate" {
		t.Fatal("new evidence did not invalidate")
	}
	s.state.Incidents[0].LastSeen = now.Add(-time.Minute)
	d.CheckedAt = now.Add(-16 * time.Minute)
	s.state.Incidents[0].ResponseDecision = &d
	if v, _ := s.Get("inc-test"); v.ResponseDecision.Need != "investigate" {
		t.Fatal("stale decision trusted")
	}
	d.CheckedAt = now
	s.state.RegisteredNodes[0].Address = "192.0.2.11"
	if v, _ := s.Get("inc-test"); v.ResponseDecision.Need != "investigate" {
		t.Fatal("new target trusted")
	}
	s.state.Incidents[0].Status = "resolved"
	if v, _ := s.Get("inc-test"); v.ResponseDecision.Need != "unnecessary" {
		t.Fatal("resolved decision")
	}
}
