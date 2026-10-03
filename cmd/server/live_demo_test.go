package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestLiveDemoCreatesVerifiedTrainingIncidentAndEnginePlans(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node-2", "192.0.2.22"); err != nil {
		t.Fatal(err)
	}
	started := false
	remote := func(_ context.Context, address string, _ sshCredential, args ...string) ([]byte, error) {
		if address != "192.0.2.22" {
			t.Fatalf("unexpected target: %s", address)
		}
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "systemd-run"):
			started = true
			return []byte("Running as unit"), nil
		case strings.Contains(command, "is-failed"):
			return []byte("failed\n"), nil
		default:
			return nil, nil
		}
	}
	incident, err := createLiveDemoFault(context.Background(), store, nil, "node-2", remote)
	if err != nil || !started || incident.Demo || !isLiveDemoTrainingIncident(incident) || incident.Status != "open" {
		t.Fatalf("live demo creation: %+v %v", incident, err)
	}
	if _, err := createLiveDemoFault(context.Background(), store, nil, "node-2", remote); err == nil {
		t.Fatal("duplicate live fault accepted")
	}
	incident, err = store.Diagnose(incident.ID)
	if err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store}
	for _, engine := range []string{"ansible", "opentofu", "shell"} {
		plan, err := service.incidentEnginePlan(incident, engine)
		if err != nil || !plan.Executable || plan.Code == "" {
			t.Fatalf("%s live plan: %+v %v", engine, plan, err)
		}
	}
	if _, err := verifyLiveDemoFault(context.Background(), store, nil, incident, remote); err == nil {
		t.Fatal("verification without approval or execution accepted")
	}
	if err := store.Approve(incident.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := store.Learn(incident.ID, "operator", "unverified claim", true); err == nil {
		t.Fatal("manual feedback bypassed live recovery verification")
	}
	incident, _ = store.Get(incident.ID)
	if err := store.RecordRunbook(incident.ID, core.RunbookRun{Mode: "execute", Runbook: "generated-shell-" + liveDemoUnit, ExitCode: 0}); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	if _, err := verifyLiveDemoFault(context.Background(), store, nil, incident, remote); err == nil {
		t.Fatal("failed training unit marked resolved")
	}
	clearRemote := func(_ context.Context, _ string, _ sshCredential, _ ...string) ([]byte, error) {
		return []byte("unknown\n"), nil
	}
	if state, err := verifyLiveDemoFault(context.Background(), store, nil, incident, clearRemote); err != nil || state != "unknown" {
		t.Fatalf("verification: %s %v", state, err)
	}
	resolved, _ := store.Get(incident.ID)
	if resolved.Status != "resolved" || len(resolved.Feedback) != 1 || !resolved.Feedback[0].Verified {
		t.Fatalf("live demo not resolved: %+v", resolved)
	}
}
