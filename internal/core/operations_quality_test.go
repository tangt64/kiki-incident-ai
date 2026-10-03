package core

import (
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSeverityHonorsPriorityAndRejectsBenignFailureCounts(t *testing.T) {
	for _, line := range []string{`{"PRIORITY":"6","MESSAGE":"error handler initialized"}`, `{"PRIORITY":6,"MESSAGE":"failed counter initialized"}`, `{"level":"info","MESSAGE":"error handler initialized"}`, "no failed services", "0 errors", "failed=0", "error_rate=0.01", "level=info msg=error-handler-ready"} {
		if event := Normalize(line, "journal", "node", time.Now()); event.Severity != "info" {
			t.Fatalf("false positive %s: %+v", line, event)
		}
	}
	for _, line := range []string{"no errors previously; nginx failed", "nginx failed to start", `{"PRIORITY":"3","MESSAGE":"disk unavailable"}`} {
		if event := Normalize(line, "journal", "node", time.Now()); event.Severity != "error" {
			t.Fatalf("missed error %s: %+v", line, event)
		}
	}
}
func TestUnknownInspectionCannotReuseOldNormalAndOpenIncidentIsSeparate(t *testing.T) {
	s, _ := Open(t.TempDir() + "/state.json")
	s.RegisterNode("node", "192.0.2.10")
	s.state.Events = []Event{{Host: "node", Time: time.Now().Add(-10 * time.Minute), Message: "ready"}}
	s.state.Incidents = []Incident{{Host: "node", Status: "open"}}
	s.SaveInspection(NodeInspection{Host: "node", At: time.Now(), Status: "unknown"})
	n := s.Nodes()[0]
	if n.Status != "상태 미확인" || n.ActiveIncidents != 1 || n.CollectionState != "stale" {
		t.Fatalf("unsafe fallback %+v", n)
	}
	s.state.Inspections[0].At = time.Now().Add(-5 * time.Minute)
	if n = s.Nodes()[0]; n.Status != "수집 지연" {
		t.Fatal(n)
	}
}
func TestEventRetentionArchivesBeforePruningAndLeavesIncidents(t *testing.T) {
	t.Setenv("INCIDENT_EVENT_RETENTION_MAX", "2")
	s, _ := Open(t.TempDir() + "/state.json")
	s.state.Incidents = []Incident{{ID: "keep", Status: "resolved"}}
	now := time.Now()
	for i := 0; i < 4; i++ {
		s.state.Events = append(s.state.Events, Event{Host: "node", Time: now.Add(time.Duration(i) * time.Second), Message: "ready"})
	}
	if err := s.ApplyEventRetention(); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Events) != 2 || len(s.state.Incidents) != 1 {
		t.Fatal("retention changed incident history")
	}
	archives, err := s.EventArchives()
	if err != nil || len(archives) != 1 {
		t.Fatal(archives, err)
	}
	f, err := s.OpenEventArchive(archives[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var events []Event
	if err := json.NewDecoder(z).Decode(&events); err != nil || len(events) != 2 {
		t.Fatal(events, err)
	}
	line, _ := json.Marshal(map[string]string{"_HOSTNAME": events[0].Host, "MESSAGE": events[0].Message, "__REALTIME_TIMESTAMP": events[0].Time.Format(time.RFC3339Nano)})
	if count, err := s.Ingest(strings.NewReader(string(line)), "replayed-journal", "node", 1); err != nil || count != 0 {
		t.Fatal("archived event replayed", count, err)
	}
	if _, err := s.OpenEventArchive("../state.json"); err == nil {
		t.Fatal("archive traversal accepted")
	}
	reopened, err := Open(s.path)
	if err != nil || len(reopened.state.Events) != 2 {
		t.Fatal("retention not persistent", err)
	}
}
func TestEquivalentJournalAndLokiEventsAreDeduplicated(t *testing.T) {
	s, _ := Open(t.TempDir() + "/state.json")
	line := `{"MESSAGE":"failed to start","UNIT":"nginx.service","_HOSTNAME":"node","__REALTIME_TIMESTAMP":"2026-10-02T01:00:00Z"}`
	s.Ingest(strings.NewReader(line), "ssh-journal", "node", 1)
	count, err := s.Ingest(strings.NewReader(line), "loki", "node", 1)
	if err != nil || count != 0 {
		t.Fatal(count, err)
	}
}
