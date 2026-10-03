package core

import (
	"testing"
	"time"
)

func TestCriticalJournalPriorities(t *testing.T) {
	for _, line := range []string{`{"PRIORITY":"2","MESSAGE":"service failed"}`, `{"PRIORITY":1,"MESSAGE":"service failed"}`} {
		if e := Normalize(line, "journal", "node", time.Now()); e.Severity != "critical" {
			t.Fatalf("critical priority lost: %+v", e)
		}
	}
}
