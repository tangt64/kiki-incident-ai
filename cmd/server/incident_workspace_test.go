package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestRecoveryFactsOnlyVerifiedExecution(t *testing.T) {
	now := time.Now().UTC()
	i := core.Incident{ID: "a", Host: "node", Unit: "api.service", Status: "resolved", VerifiedAt: &now}
	task := core.GeneratedTask{Executable: true, Engine: "shell", IncidentID: i.ID, Host: i.Host, Unit: i.Unit, Fingerprint: "f", Code: "private-script",
		Verification: &core.TaskVerification{Recovered: true, At: now, State: "active", Details: "private-log"},
		Runs:         []core.RunbookRun{{Mode: "execute", At: now, Fingerprint: "f", Output: "private-output"}}}
	facts, ok := recoveryFacts(task, i)
	if !ok || strings.Contains(facts, "private") || !strings.Contains(facts, "api.service") {
		t.Fatal(facts)
	}
	for _, change := range []func(*core.GeneratedTask){
		func(t *core.GeneratedTask) { t.Executable = false },
		func(t *core.GeneratedTask) { t.Verification = nil },
		func(t *core.GeneratedTask) { t.IncidentID = "b" },
		func(t *core.GeneratedTask) { t.Fingerprint = "changed" },
		func(t *core.GeneratedTask) { t.Runs = nil },
		func(t *core.GeneratedTask) { t.Runs = []core.RunbookRun{{Mode: "inspect"}} },
		func(t *core.GeneratedTask) {
			t.Runs = []core.RunbookRun{{Mode: "execute", Fingerprint: "f", ExitCode: 1}}
		},
	} {
		other := task
		change(&other)
		if _, ok := recoveryFacts(other, i); ok {
			t.Fatal("unverified task accepted")
		}
	}
}
