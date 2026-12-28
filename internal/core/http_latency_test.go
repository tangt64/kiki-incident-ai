package core

import (
	"strings"
	"testing"
	"time"
)

func TestSuccessfulLatencyIsolation(t *testing.T) {
	s, err := Open(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	block := []string{"[perf] slow-api {", "requestId: '32f27db5-a3f8-483e-b16f-d49c21a63d15',", "instance: 1,", "role: 'primary',", "method: 'GET',", "path: '/api/test',", "status: 200,", "ms: 1100,", "dbPool: { initialized: true, max: 20, total: 3, idle: 3, waiting: 0 }", "}"}
	now := time.Now()
	for j, m := range append(block, strings.Split(strings.Replace(strings.Join(block, "\n"), "200", "503", 1), "\n")...) {
		s.state.Events = append(s.state.Events, Event{Host: "node", Unit: "api.service", ID: newID("evt"), Source: "journal", Time: now.Add(time.Duration(j) * time.Millisecond), Severity: "error", Message: m})
	}
	if n, e := s.Correlate(); n != 2 || e != nil {
		t.Fatal(n, e)
	}
	for _, i := range s.List() {
		if len(i.Evidence) != 10 || IsLatency(i) != (i.Evidence[6].Message == "status: 200,") {
			t.Fatal(i.Key)
		}
	}
	if n, e := s.Correlate(); n != 0 || e != nil {
		t.Fatal(n, e)
	}
	mixed := append([]Event{s.state.Events[0], {PID: "proxy", Message: "access"}}, s.state.Events[1:]...)
	if len(latencyEvents(mixed)) != 10 || latencyEvents(mixed)[1] {
		t.Fatal("independent proxy event")
	}
	s.state.Events[3].PID = "different"
	if len(latencyEvents(s.state.Events)) != 0 {
		t.Fatal("mixed frame")
	}
	if len(latencyEvents([]Event{{Message: `{"event":"http.slow","status":200,"method":"GET","path":"/","duration_ms":700}`}, {Message: `{"event":"http.slow","status":500,"method":"GET","path":"/","duration_ms":900}`}})) != 1 {
		t.Fatal("structured")
	}
}

func TestRoutineTelemetry(t *testing.T) {
	msg := "2026-12-17 11:25:41.301 UTC [51] LOG:  checkpoint starting: time"
	if !MonitorSuccess(msg) || MonitorSuccess(msg+" error") || MonitorSuccess("ERROR: checkpoint starting: time") {
		t.Fatal("checkpoint")
	}
	ok := `{"action":"monitor","stage":"","status":200,"subject":"api","time":1797506681789}`
	if !MonitorSuccess(ok) || MonitorSuccess(strings.Replace(ok, "200", "503", 1)) {
		t.Fatal("monitor")
	}
}
func TestValidationLatencyCurrentAndHistorical(t *testing.T) {
	for _, historical := range []bool{true, false} {
		s, err := Open(t.TempDir() + "/db.json")
		if err != nil {
			t.Fatal(err)
		}
		n, err := s.RegisterNode("h", "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Repeat("a", 64)
		scope := &ValidationScope{Pod: strings.Repeat("f", 64), IDs: []string{id}}
		if !historical {
			s.SetValidation(n.Host, n.Address, scope)
		}
		for _, cid := range []string{id, strings.Repeat("b", 64)} {
			s.state.Events = append(s.state.Events, Event{ID: newID("evt"), Host: n.Host, NodeID: n.ID, Unit: "user@123.service", Command: "conmon", Container: cid, Time: time.Now(), Source: "ssh-journal:h", Severity: "error", Message: `{"event":"http.slow","status":200,"method":"GET","path":"/","duration_ms":700}`})
		}
		if count, err := s.Correlate(); count != 2 || err != nil {
			t.Fatal(count, err)
		}
		s.SetValidation(n.Host, n.Address, scope)
		for range 2 {
			if count, err := s.Correlate(); count != 0 || err != nil {
				t.Fatal(count, err)
			}
			for _, i := range s.List() {
				if !IsLatency(i) || len(i.Evidence) != 1 || (i.Evidence[0].Container == id) != (i.Environment == "validation") || strings.Count(i.Title, "검증 환경") > 1 || i.Status != "open" {
					t.Fatal(i.Key, i.Environment)
				}
			}
		}
	}
}
func TestContainerTaskIsolation(t *testing.T) {
	s, err := Open(t.TempDir() + "/test.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"[worker] nightly task failed {", "projectName: 'test',", "message: 'authentication failed (401)'", "}"} {
		s.state.Events = append(s.state.Events, Event{Host: "node", Unit: "user@42.service", Command: "conmon", Container: strings.Repeat("a", 64), ID: newID("evt"), Source: "ssh-journal:test", Time: time.Now(), Severity: "error", Message: line})
	}
	if n, e := s.Correlate(); n != 2 || e != nil {
		t.Fatal(n, e)
	}
	if n, e := s.Correlate(); n != 0 || e != nil {
		t.Fatal(n, e)
	}
	for _, i := range s.List() {
		if len(i.Evidence) != 4 || (!IsContainerTask(i) && len(i.TaskRefs) != 4) {
			t.Fatal(i.Key)
		}
	}
}
