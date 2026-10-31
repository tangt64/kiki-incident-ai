package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestInspectionEvidenceFreshnessAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.state.Events = append(s.state.Events, Event{ID: "old", Host: "node01", Time: time.Now().Add(-time.Hour), Message: "old failure"}, Event{ID: "new", Host: "node01", Time: time.Now(), Message: "recent failure"})
	if got := s.RecentNodeEvidence("node01", 10); len(got) != 1 || got[0].EventID != "new" {
		t.Fatalf("evidence: %+v", got)
	}
	if _, err := s.SaveInspection(NodeInspection{Host: "node01", At: time.Now(), Status: "warning", Summary: "최근 장애"}); err != nil {
		t.Fatal(err)
	}
	if nodes := s.Nodes(); len(nodes) != 1 || nodes[0].Status != "주의" {
		t.Fatalf("node inspection status: %+v", nodes)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Inspections("node01", 10); len(got) != 1 || got[0].ID == "" {
		t.Fatalf("inspection: %+v", got)
	}
}
