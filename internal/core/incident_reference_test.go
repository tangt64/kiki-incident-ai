package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIncidentSearchAndQuestionSnapshotAreBounded(t *testing.T) {
	s, err := Open(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		status := "analyzed"
		if i == 29 {
			status = "resolved"
		}
		s.state.Incidents = append(s.state.Incidents, Incident{ID: fmt.Sprintf("inc-%02d", i), Host: "node-2", Unit: "api.service", Title: "HTTP 오류", Status: status, LastSeen: time.Unix(int64(i), 0), Diagnosis: strings.Repeat("진단", 3000), Evidence: []Evidence{{EventID: "e", Severity: "critical", Message: strings.Repeat("large journal", 100000)}}, RunbookRuns: []RunbookRun{{Output: strings.Repeat("result", 10000)}}})
	}
	s.state.Incidents = append(s.state.Incidents, Incident{ID: "other", Host: "node-20", Title: "unrelated"})
	result := s.SearchIncidents("node-2 api", "node-2", 12)
	if len(result) != 12 || result[0].ID != "inc-28" || result[0].Severity != "critical" {
		t.Fatalf("search=%+v", result)
	}
	data, _ := json.Marshal(result)
	if len(data) > 15000 || strings.Contains(string(data), "large journal") {
		t.Fatalf("oversized metadata %d", len(data))
	}
	snapshot, ok := s.IncidentQuestionSnapshot("inc-28")
	if !ok || len([]rune(snapshot.Diagnosis)) > 1201 || len([]rune(snapshot.Evidence[0].Message)) > 601 || len([]rune(snapshot.RunbookRuns[0].Output)) > 801 {
		t.Fatal("unbounded context")
	}
	snapshot.Evidence[0].Message = "modified"
	if s.state.Incidents[28].Evidence[0].Message == "modified" {
		t.Fatal("snapshot aliases stored evidence")
	}
	if _, ok := s.IncidentQuestionSnapshot("missing"); ok {
		t.Fatal("unknown reference accepted")
	}
}
