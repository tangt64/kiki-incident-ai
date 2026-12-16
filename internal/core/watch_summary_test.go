package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWatchSummaryCoversFleetWithoutEvidencePayload(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node-1", "10.0.0.1")
	s.RegisterNode("node-2", "10.0.0.2")
	s.SaveInspection(NodeInspection{Host: "node-1", At: time.Now(), Status: "critical", Analysis: strings.Repeat("내용", 1000), Evidence: []Evidence{{Message: strings.Repeat("large log", 10000)}}})
	for i := 0; i < 30; i++ {
		s.SaveInspection(NodeInspection{Host: "node-2", At: time.Now(), Status: "normal"})
	}
	rows := s.WatchSummaries()
	if len(rows) != 2 || rows[0].Status != "critical" || rows[0].EvidenceCount != 1 || len(rows[0].Evidence) != 0 || len([]rune(rows[0].Analysis)) > 241 {
		t.Fatalf("bad summaries: %+v", rows)
	}
	s.RegisterNode("node-3", "10.0.0.3")
	rows = s.WatchSummaries()
	if len(rows) != 3 || rows[2].Status != "unknown" {
		t.Fatal("uncollected node omitted")
	}
	s.AddAgentMessage(AgentMessage{Role: "observer", Host: "node-1", Text: "one"})
	s.AddAgentMessage(AgentMessage{Role: "observer", Host: "node-2", Text: "two"})
	filtered := s.RecentAgentMessages(60, "node-1")
	if len(filtered) != 1 || filtered[0].Host != "node-1" {
		t.Fatal("cross-node message leaked into selection")
	}
}
