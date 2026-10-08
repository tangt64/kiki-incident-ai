package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOutputRetentionPreservesEvidenceFailuresAndUnverifiedWork(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(0, 0, -90)
	output := strings.Repeat("successful execution\n", 100)
	for _, v := range []struct {
		id, status string
		verified   bool
		code       int
	}{{"eligible", "resolved", true, 0}, {"open", "approved", true, 0}, {"unverified", "resolved", false, 0}, {"failure", "resolved", true, 1}} {
		i := Incident{ID: v.id, Status: v.status, RunbookRuns: []RunbookRun{{At: old, ExitCode: v.code, Output: output}}, Evidence: []Evidence{{Message: "original evidence"}}, Diagnosis: "diagnosis"}
		if v.verified {
			i.VerifiedAt = &old
		}
		s.state.Incidents = append(s.state.Incidents, i)
	}
	cutoff := time.Now().AddDate(0, 0, -30)
	count, bytes, err := s.RetainRunOutput(cutoff, false)
	if err != nil || count != 1 || bytes <= 0 {
		t.Fatal(count, bytes, err)
	}
	if s.state.Incidents[0].RunbookRuns[0].Output != output {
		t.Fatal("preview mutated output")
	}
	count, _, err = s.RetainRunOutput(cutoff, true)
	if err != nil || count != 1 {
		t.Fatal(count, err)
	}
	for _, i := range s.state.Incidents {
		if i.Evidence[0].Message != "original evidence" || i.Diagnosis != "diagnosis" {
			t.Fatal("evidence changed")
		}
		if i.ID != "eligible" && i.RunbookRuns[0].Output != output {
			t.Fatal("protected output changed", i.ID)
		}
	}
	reopened, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.state.Incidents[0].RunbookRuns[0].Output != expiredRunOutput {
		t.Fatal("expiry was not persistent")
	}
	count, _, err = s.RetainRunOutput(cutoff, true)
	if err != nil || count != 0 {
		t.Fatal("retention not idempotent")
	}
}
