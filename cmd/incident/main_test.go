package main

import (
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestManualVerifyCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.json")
	t.Setenv("INCIDENT_DATA", path)
	s, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Ingest(strings.NewReader(`{"MESSAGE":"demo failed","_HOSTNAME":"node03","_SYSTEMD_UNIT":"demo.service","PRIORITY":"3"}`), "journal", "node03", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Correlate(); err != nil {
		t.Fatal(err)
	}
	id := s.List()[0].ID
	if _, err = s.Diagnose(id); err != nil {
		t.Fatal(err)
	}
	if err = s.Approve(id, "operator"); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"verify", "--engineer", "operator", "--result", "서비스 상태 확인", id}); err != nil {
		t.Fatal(err)
	}
	reopened, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := reopened.Get(id)
	if !ok || v.Status != "resolved" || len(v.Feedback) != 1 || !v.Feedback[0].Verified {
		t.Fatalf("verification not persisted: %+v", v)
	}
}
