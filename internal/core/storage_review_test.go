package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestStreamStateRoundTripAndTrailingData(t *testing.T) {
	now := time.Now().UTC()
	state := State{Events: []Event{}, Incidents: []Incident{{ID: "i", FirstSeen: now, Evidence: []Evidence{{EventID: "one", Message: "장애 \"quoted\""}}, ResponseDecision: &ResponseDecision{Need: "required", CheckedAt: now}}}, RemovedNodes: map[string]bool{"removed": true}, GeneratedTasks: []GeneratedTask{{ID: "t", Code: "#!/bin/sh\ntrue", Activity: "executing", ActivityAt: now}}}
	var b bytes.Buffer
	if err := writeState(&b, state); err != nil {
		t.Fatal(err)
	}
	var got State
	if err := readState(bytes.NewReader(b.Bytes()), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state, got) {
		t.Fatalf("state contract changed: %+v", got)
	}
	var canonical State
	if err := json.Unmarshal(b.Bytes(), &canonical); err != nil {
		t.Fatal(err)
	}
	if err := readState(bytes.NewReader(append(b.Bytes(), []byte("{}")...)), &got); err == nil {
		t.Fatal("trailing data accepted")
	}
	if err := readState(bytes.NewReader([]byte(`{"incidents":[`)), &got); err == nil {
		t.Fatal("truncated state accepted")
	}
}
func TestEvidenceMigrationPreservesHistoryAndDeduplication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := Open(path)
	now := time.Now().UTC()
	v := Incident{ID: "i", Key: "n|test.service", Host: "n", Unit: "test.service", Status: "open", LastSeen: now}
	for i := 0; i < 1000; i++ {
		e := Event{ID: fmt.Sprint(i), Host: "n", Unit: v.Unit, Time: now, Severity: "error", Source: "journal", Message: fmt.Sprintf("error %d", i)}
		s.state.Events = append(s.state.Events, e)
		v.Evidence = append(v.Evidence, Evidence{EventID: e.ID, Time: e.Time, Source: e.Source, Severity: e.Severity, Message: e.Message})
	}
	s.state.Incidents = []Incident{v}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactEvidence(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	current, _ := reopened.Get("i")
	if len(current.Evidence) != 200 || current.ArchivedEvidenceCount != 800 {
		t.Fatal("active evidence not bounded")
	}
	for offset := 0; offset < 1000; offset += 100 {
		page, total, e := reopened.EvidencePage("i", offset, 100)
		if e != nil || total != 1000 || len(page) != 100 {
			t.Fatalf("page lost: %v %d", e, total)
		}
		for j, e := range page {
			if e.EventID != fmt.Sprint(offset+j) {
				t.Fatal("original evidence order lost")
			}
		}
	}
	if _, e := reopened.Correlate(); e != nil {
		t.Fatal(e)
	}
	current, _ = reopened.Get("i")
	if len(current.Evidence) != 200 {
		t.Fatal("archived events duplicated")
	}
	preview := reopened.ListPreviews()[0]
	if len(preview.Evidence) != 3 || preview.ArchivedEvidenceCount+3 != 1000 {
		t.Fatal("summary count lost")
	}
	if err := reopened.CompactEvidence(); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(path + ".evidence-archives")
	if len(files) != 1 {
		t.Fatal("idempotent migration created duplicate archives")
	}
}
func TestSharedNodeWorkCancellationAndIndependentTargets(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	release, e := s.AcquireNodeWork(context.Background(), "n", "host:22", "repair")
	if e != nil {
		t.Fatal(e)
	}
	other, e := s.AcquireNodeWork(context.Background(), "m", "other:22", "install")
	if e != nil {
		t.Fatal(e)
	}
	other()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, e = s.AcquireNodeWork(ctx, "alias", "host:22", "monitoring"); e == nil {
		t.Fatal("overlapping remote writers allowed")
	}
	release()
	release()
	if len(s.NodeWorkStatus()) != 0 {
		t.Fatal("node work did not clear")
	}
	after, e := s.AcquireNodeWork(context.Background(), "alias", "host:22", "install")
	if e != nil {
		t.Fatal(e)
	}
	after()
}
func TestTaskReconnectRecoveryDoesNotExecute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := Open(path)
	s.state.GeneratedTasks = []GeneratedTask{{ID: "task", Activity: "executing"}}
	if e := s.save(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RecoverTaskActivity(); e != nil {
		t.Fatal(e)
	}
	task, _ := s.GeneratedTask("task")
	if task.Activity != "interrupted" || len(task.Events) != 1 {
		t.Fatal("interrupted execution not recovered")
	}
	if e = s.RecoverTaskActivity(); e != nil {
		t.Fatal(e)
	}
	task, _ = s.GeneratedTask("task")
	if len(task.Events) != 1 {
		t.Fatal("recovery duplicated")
	}
}
