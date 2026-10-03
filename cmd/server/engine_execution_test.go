package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestIncidentEnginesReviewCheckAndSingleExecution(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("rocky-one", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store, busy: make(chan struct{}, 1), execution: true}
	credentials, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := credentials.save("rocky-one", sshCredential{User: "rocky", Port: 2222}); err != nil {
		t.Fatal(err)
	}
	service.credentials = credentials
	incident := core.Incident{ID: "inc-test", Host: "rocky-one", Unit: "nginx.service", Status: "approved", ApprovedBy: "operator", LastSeen: time.Now(), Evidence: []core.Evidence{{Time: time.Now(), Source: "journal", Message: "nginx service failed"}}}
	for _, engine := range []string{"ansible", "shell", "opentofu"} {
		p, err := service.incidentEnginePlan(incident, engine)
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		if p.Fingerprint == "" || p.Code == "" || strings.Contains(p.Code, "touch /tmp") {
			t.Fatalf("invalid %s plan: %+v", engine, p)
		}
		if engine == "opentofu" && (!strings.Contains(p.Code, "terraform_data") || !strings.Contains(p.Code, "-p 2222")) {
			t.Fatal("missing OpenTofu resource")
		}
	}
	plan, _ := service.incidentEnginePlan(incident, "shell")
	service.engineInvoke = func(_ context.Context, _ incidentEnginePlan, _ string) ([]byte, error) { return []byte("ok"), nil }
	if err := service.manualExecutionEligible(incident, plan, "execute"); err != nil {
		t.Fatal(err)
	}
	if err := validPriorEngineCheck(incident, "generated-shell-nginx.service", plan.Fingerprint); err == nil {
		t.Fatal("execution without check accepted")
	}
	incident.RunbookRuns = []core.RunbookRun{{At: time.Now(), Mode: "check", Runbook: "generated-shell-nginx.service", Fingerprint: plan.Fingerprint, ExitCode: 0}}
	if err := validPriorEngineCheck(incident, "generated-shell-nginx.service", plan.Fingerprint); err != nil {
		t.Fatal(err)
	}
	incident.RunbookRuns = append(incident.RunbookRuns, core.RunbookRun{At: time.Now(), Mode: "execute", Runbook: "generated-ansible-nginx.service", ExitCode: 0})
	if err := validPriorEngineCheck(incident, "generated-shell-nginx.service", plan.Fingerprint); err == nil {
		t.Fatal("cross-engine repeat accepted")
	}
	incident.LastSeen = time.Now().Add(-time.Hour)
	if err := service.manualExecutionEligible(incident, plan, "execute"); err == nil {
		t.Fatal("stale evidence accepted")
	}
}

func TestIncidentEngineRejectsUnregisteredOrInspectOnly(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store}
	incident := core.Incident{ID: "inc-test", Host: "rocky-one", Unit: "nginx.service", Status: "analyzed", LastSeen: time.Now(), Evidence: []core.Evidence{{Time: time.Now(), Message: "service failed"}}}
	if _, err := service.incidentEnginePlan(incident, "shell"); err == nil {
		t.Fatal("unregistered host accepted")
	}
	if _, err := store.RegisterNode("rocky-one", "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	incident.Evidence = []core.Evidence{{Time: time.Now(), Message: "inspect service"}}
	if _, err := service.incidentEnginePlan(incident, "opentofu"); err == nil {
		t.Fatal("inspect-only incident executable")
	}
}
