package core

import "testing"

func TestLegacyEvidenceSeverityDoesNotInventArchivedLevels(t *testing.T) {
	s, err := Open(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	s.state.Events = []Event{{ID: "retained", Severity: "warning"}}
	s.state.Incidents = []Incident{{ID: "incident", Evidence: []Evidence{{EventID: "retained"}, {EventID: "archived"}, {EventID: "explicit", Severity: "critical"}}}}
	got := s.List()[0].Evidence
	if got[0].Severity != "warning" || got[1].Severity != "" || got[2].Severity != "critical" {
		t.Fatal("incorrect evidence provenance", got)
	}
	if s.state.Incidents[0].Evidence[0].Severity != "" {
		t.Fatal("read-only reconstruction changed stored evidence")
	}
}
