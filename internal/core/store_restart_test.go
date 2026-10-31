package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreRestartPersistsEveryInterruptedRecoveryPhase(t *testing.T) {
	for _, phase := range []string{"reserved", "executing", "verifying"} {
		t.Run(phase, func(t *testing.T) {
			s, p := recoveryStore(t)
			failureSeries(t, s, p)
			recoveryGrant(t, s, p)
			a := reserveRecovery(t, s, p)
			if phase != "reserved" {
				if err := s.AuthorizeServiceRecoveryExecution(a.ID, "credential-digest"); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "verifying" {
				if err := s.MarkServiceRecoveryVerifying(a.ID); err != nil {
					t.Fatal(err)
				}
			}
			reopened, err := Open(s.path)
			if err != nil {
				t.Fatal(err)
			}
			first := reopened.ServiceRecoveryAttempts(p.ID, 10)[0]
			// A second open must read the interruption from disk, rather than
			// reconciling it again or resetting the retry budget.
			reopened, err = Open(s.path)
			if err != nil {
				t.Fatal(err)
			}
			history := reopened.ServiceRecoveryAttempts(p.ID, 10)
			budget := reopened.ServiceRecoveryView(p.ID).Budget
			if len(history) != 1 || history[0].ID != a.ID || history[0].State != "interrupted" ||
				history[0].CompletedAt.IsZero() || !history[0].CompletedAt.Equal(first.CompletedAt) ||
				budget.Attempts != 1 || budget.InFlightID != "" {
				t.Fatalf("restart reconciliation was not durable: %+v %+v", history, budget)
			}
		})
	}
}

func TestStoreInvalidReadClosesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(path, []byte(`{"events": [`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "read store:") {
		t.Fatalf("invalid store accepted or read error lost: %v", err)
	}
	// Windows rejects this rename if the failed read leaked its open handle.
	if err := os.Rename(path, path+".closed"); err != nil {
		t.Fatal(err)
	}
}
