package core

import (
	"strings"
	"testing"
	"time"
)

func TestUpdateNodeAddressPreservesRegistration(t *testing.T) {
	path := t.TempDir() + "/incidents.json"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("node01", "old.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateNodeAddress("node01", "new.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateNodeAddress("node01", "bad/path"); err == nil {
		t.Fatal("invalid address accepted")
	}
	if _, err := s.UpdateNodeAddress("missing", "new.example.com"); err == nil {
		t.Fatal("missing node accepted")
	}
	reloaded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes := reloaded.Nodes()
	if len(nodes) != 1 || nodes[0].Address != "new.example.com" || !nodes[0].Registered {
		t.Fatalf("nodes: %+v", nodes)
	}
}

func TestNodeCurrentStatusIsSeparateFromOpenIncidents(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("node01", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	s.state.Incidents = []Incident{{Host: "node01", Status: "analyzed"}}
	// An open incident is work history, not evidence of a current fault.
	if nodes := s.Nodes(); nodes[0].Status != "미수집" || nodes[0].ActiveIncidents != 1 {
		t.Fatalf("fallback: %+v", nodes)
	}
	s.state.Inspections = []NodeInspection{{Host: "node01", At: time.Now().UTC(), Status: "normal"}}
	if nodes := s.Nodes(); nodes[0].Status != "정상" || nodes[0].ActiveIncidents != 1 {
		t.Fatalf("current normal: %+v", nodes)
	}
	s.state.Inspections[0].Status = "warning"
	if nodes := s.Nodes(); nodes[0].Status != "주의" || nodes[0].ActiveIncidents != 1 {
		t.Fatalf("current warning: %+v", nodes)
	}
	s.state.Inspections[0].At = time.Now().UTC().Add(-11 * time.Minute)
	if nodes := s.Nodes(); nodes[0].Status != "미수집" {
		t.Fatalf("expired check: %+v", nodes)
	}
}

func TestObservedNodeRemovalKeepsHistoryAndBlocksLateInspection(t *testing.T) {
	s, err := Open(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Ingest(strings.NewReader(`{"_HOSTNAME":"observed","MESSAGE":"ready"}`), "journal", "observed", 1); err != nil {
		t.Fatal(err)
	}
	if err = s.RemoveNode("observed"); err != nil {
		t.Fatal(err)
	}
	if len(s.Nodes()) != 0 || !s.IsNodeRemoved("observed") {
		t.Fatal("observed node not removed")
	}
	if _, err = s.SaveInspection(NodeInspection{Host: "observed", At: time.Now(), Status: "normal"}); err == nil {
		t.Fatal("late inspection accepted")
	}
	if err = s.RemoveNode("missing"); err == nil {
		t.Fatal("unknown node accepted")
	}
}

func TestAgentConversationPersists(t *testing.T) {
	path := t.TempDir() + "/incidents.json"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAgentMessage(AgentMessage{RoundID: "round-1", Role: "auditor", Text: "실행 보류"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	messages := reopened.RecentAgentMessages(10)
	if len(messages) != 1 || messages[0].ID == "" || messages[0].Role != "auditor" {
		t.Fatalf("messages=%+v", messages)
	}
}

func TestRecentAgentMessagesFoldsHistoricalRepeats(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range []AgentMessage{
		{Role: "observer", Text: "장애 1대"},
		{Role: "auditor", Host: "node-01", Text: "실행 보류"},
		{Role: "observer", Text: "장애 1대"},
		{Role: "auditor", Host: "node-01", Text: "실행 보류"},
		{Role: "observer", Text: "장애 0대"},
		{Role: "observer", Text: "장애 1대"},
	} {
		if _, err := s.AddAgentMessage(message); err != nil {
			t.Fatal(err)
		}
	}
	messages := s.RecentAgentMessages(10)
	if len(messages) != 4 || messages[2].Text != "장애 0대" || messages[3].Text != "장애 1대" {
		t.Fatalf("visible transitions=%+v", messages)
	}
}

func TestRemovedNodeStaysOutOfListDespiteHistory(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("test-host", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(strings.NewReader(`{"_HOSTNAME":"test-host","UNIT":"test.service","MESSAGE":"test failed"}`+"\n"), "test", "test-host", 10); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveNode("test-host"); err != nil {
		t.Fatal(err)
	}
	for _, node := range s.Nodes() {
		if node.Host == "test-host" {
			t.Fatal("removed node returned")
		}
	}
	if _, err := s.RegisterNode("test-host", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, node := range s.Nodes() {
		if node.Host == "test-host" && node.Registered {
			found = true
		}
	}
	if !found {
		t.Fatal("re-registered node missing")
	}
}

func TestGatewayTargetHostOverridesJournalHostname(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("node2", "127.0.0.175"); err != nil {
		t.Fatal(err)
	}
	line := `{"__CURSOR":"cursor-one","_HOSTNAME":"rocky-lab-02","MESSAGE":"ready"}`
	if _, err := s.IngestGateway(strings.NewReader(line), "gatewayd:127.0.0.175:19531", "node2", 10); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Events) != 1 || s.state.Events[0].Host != "node2" || s.state.Events[0].SourceHost != "rocky-lab-02" {
		t.Fatalf("gateway event: %+v", s.state.Events)
	}
	if nodes := s.Nodes(); len(nodes) != 1 || nodes[0].Status == "미수집" {
		t.Fatalf("nodes: %+v", nodes)
	}
}

func TestNormalizeJournal(t *testing.T) {
	e := Normalize(`{"MESSAGE":"nginx failed","_HOSTNAME":"node01","_SYSTEMD_UNIT":"nginx.service","_PID":"42","PRIORITY":"3","__CURSOR":"s=1","__REALTIME_TIMESTAMP":"1789956000000000"}`, "journal", "fallback", time.Now())
	if e.Host != "node01" || e.Unit != "nginx.service" || e.PID != "42" || e.Severity != "error" || e.Cursor != "s=1" || e.Time.IsZero() {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestNormalizeSystemdManagerJournalUsesManagedUnit(t *testing.T) {
	e := Normalize(`{"MESSAGE":"incident-demo-fault.service: Failed with result 'exit-code'.","_SYSTEMD_UNIT":"init.scope","UNIT":"incident-demo-fault.service"}`, "journal", "node01", time.Now())
	if e.Unit != "incident-demo-fault.service" || e.Severity != "error" {
		t.Fatalf("systemd manager event: %+v", e)
	}
}

func TestRegisteredNodePersistsAndReceivesStatus(t *testing.T) {
	path := t.TempDir() + "/incidents.json"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("node01", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("NODE01", ""); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := s.RegisterNode("bad host", ""); err == nil {
		t.Fatal("invalid host accepted")
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes := s.Nodes()
	if len(nodes) != 1 || nodes[0].Status != "미수집" || nodes[0].Address != "192.0.2.10" {
		t.Fatalf("registered node: %+v", nodes)
	}
	if _, err := s.Ingest(strings.NewReader(`{"MESSAGE":"ready","_HOSTNAME":"node01"}`), "journal", "node01", 10); err != nil {
		t.Fatal(err)
	}
	nodes = s.Nodes()
	if len(nodes) != 1 || nodes[0].Status != "상태 미확인" {
		t.Fatalf("collected node: %+v", nodes)
	}
}

func TestIngestDeduplicatesJournalCursor(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	line := `{"MESSAGE":"nginx failed","_HOSTNAME":"node01","_SYSTEMD_UNIT":"nginx.service","__CURSOR":"s=1","PRIORITY":"3"}`
	for i, want := range []int{1, 0} {
		got, err := s.Ingest(strings.NewReader(line), "gatewayd:node01:19531", "node01", 10)
		if err != nil || got != want {
			t.Fatalf("ingest %d: got %d want %d err %v", i, got, want, err)
		}
	}
	if len(s.List()) != 0 {
		t.Fatal("correlation should still be explicit")
	}
	if n, err := s.Correlate(); err != nil || n != 1 {
		t.Fatalf("correlate: %d %v", n, err)
	}
	if len(s.List()[0].Evidence) != 1 {
		t.Fatal("duplicate evidence")
	}
}

func TestIncidentLifecycle(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	log := `{"MESSAGE":"nginx failed","_HOSTNAME":"node01","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"3"}`
	if _, err = s.Ingest(strings.NewReader(log), "journal", "node01", 10); err != nil {
		t.Fatal(err)
	}
	n, err := s.Correlate()
	if err != nil || n != 1 {
		t.Fatalf("correlate: %d, %v", n, err)
	}
	n, err = s.Correlate()
	if err != nil || n != 0 {
		t.Fatalf("duplicate correlation: %d, %v", n, err)
	}
	items := s.List()
	if len(items) != 1 || len(items[0].Evidence) != 1 {
		t.Fatalf("incidents: %+v", items)
	}
	id := items[0].ID
	if _, err = s.Diagnose(id); err != nil {
		t.Fatal(err)
	}
	if err = s.Approve(id, "operator"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Diagnose(id); err != nil || v.Status != "approved" {
		t.Fatalf("re-diagnosis removed approval: %+v %v", v, err)
	}
	if err = s.Learn(id, "operator", "replaced invalid nginx config", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Diagnose(id); err == nil {
		t.Fatal("resolved incident was re-diagnosed")
	}
	reopened, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := reopened.Get(id)
	if !ok || v.Status != "resolved" || len(v.Feedback) != 1 {
		t.Fatalf("persisted incident: %+v", v)
	}
}
