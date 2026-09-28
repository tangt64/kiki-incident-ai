package core

import (
	"strings"
	"testing"
	"time"
)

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
	if len(nodes) != 1 || nodes[0].Status != "정상" {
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
