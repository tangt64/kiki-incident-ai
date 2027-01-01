package core

import (
	"testing"
	"time"
)

func TestLatestExecutionSucceededRequiresCurrentEvidence(t *testing.T) {
	now := time.Now().UTC()
	success := RunbookRun{Mode: "execute", At: now}
	failure := RunbookRun{Mode: "execute", At: now.Add(time.Second), ExitCode: 1}
	tests := []struct {
		name string
		last time.Time
		runs []RunbookRun
		want bool
	}{
		{"current success", now, []RunbookRun{success}, true},
		{"older than incident evidence", now.Add(time.Second), []RunbookRun{success}, false},
		{"newer attempt failed", now, []RunbookRun{success, failure}, false},
		{"check does not supersede execution", now, []RunbookRun{success, {Mode: "check", ExitCode: 1}}, true},
		{"missing execution timestamp", now, []RunbookRun{{Mode: "execute"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := latestExecutionSucceeded(Incident{LastSeen: tc.last, RunbookRuns: tc.runs}); got != tc.want {
				t.Fatalf("latestExecutionSucceeded = %t, want %t", got, tc.want)
			}
		})
	}
}
