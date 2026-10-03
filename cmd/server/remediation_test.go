package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestAutoAuthorizationRequiresAdminAndReviewedFingerprint(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node-01", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Ingest(strings.NewReader(`{"_HOSTNAME":"node-01","UNIT":"demo-app.service","PRIORITY":"3","MESSAGE":"service failed"}`), "journal", "node-01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Correlate(); err != nil {
		t.Fatal(err)
	}
	incident := store.List()[0]
	if _, err := store.Diagnose(incident.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(incident.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	runner := &runbookService{store: store, execution: true}
	plan, err := remediationFor(incident, runner)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := runner.inventoryFor(incident)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	mux := http.NewServeMux()
	runner.registerRemediation(mux, "admin-token")
	for _, test := range []struct {
		token, fingerprint string
		want               int
	}{{"ordinary", fingerprint, 403}, {"admin-token", "wrong", 409}, {"admin-token", fingerprint, 200}} {
		body := fmt.Sprintf(`{"fingerprint":%q,"operator":"admin"}`, test.fingerprint)
		req := httptest.NewRequest(http.MethodPost, "/api/incidents/"+incident.ID+"/remediation/authorize-auto", strings.NewReader(body))
		req.Header.Set("X-Incident-Token", test.token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != test.want {
			t.Fatalf("token=%s fingerprint=%s got %d: %s", test.token, test.fingerprint, w.Code, w.Body.String())
		}
	}
	updated, _ := store.Get(incident.ID)
	if updated.AutoApprovedFingerprint != fingerprint || updated.AutoApprovedBy != "admin" {
		t.Fatalf("authorization: %+v", updated)
	}
}

func TestRemediationPlanSelection(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("kiki-node-01", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store}
	training := core.Incident{Host: "kiki-node-01", Unit: "kiki-demo-fault-agent.service", Status: "approved", Evidence: []core.Evidence{{Message: "training service failed"}}}
	plan, err := remediationFor(training, service)
	if err != nil || !plan.Executable || plan.Kind != "training-reset-failed" || !strings.Contains(plan.Playbook, "reset-failed") {
		t.Fatalf("training plan: %+v, %v", plan, err)
	}
	ordinary := core.Incident{Host: "web-01", Unit: "nginx.service", Status: "analyzed"}
	plan, err = remediationFor(ordinary, service)
	if err != nil || plan.Executable || plan.Kind != "inspect-only" || strings.Contains(plan.Playbook, "reset-failed") {
		t.Fatalf("inspection plan: %+v, %v", plan, err)
	}
	ordinary.Evidence = []core.Evidence{{Message: "nginx.service: Failed with result 'exit-code'."}}
	plan, err = remediationFor(ordinary, service)
	if err != nil || plan.Kind != "service-restart-review" || plan.Executable || !strings.Contains(plan.RepairPlaybook, "state: restarted") || !strings.Contains(plan.RepairPlaybook, "repaired_state.stdout == 'active'") || !strings.Contains(plan.RepairShellScript, "systemctl restart") {
		t.Fatalf("service repair plan: %+v, %v", plan, err)
	}
	ordinary.Evidence = []core.Evidence{{Message: "Failed to read key from file '/etc/ssl/private/journal-remote.pem': No such file or directory"}}
	plan, err = remediationFor(ordinary, service)
	if err != nil || !strings.Contains(plan.RepairPlaybook, "required_key.stat.exists") || !strings.Contains(plan.RepairReason, "재시작만으로는 해결되지 않습니다") || !strings.Contains(plan.RepairShellScript, "key_path='/etc/ssl/private/journal-remote.pem'") {
		t.Fatalf("missing key plan: %+v, %v", plan, err)
	}
	ordinary.Evidence = []core.Evidence{{Message: "No space left on device"}}
	plan, err = remediationFor(ordinary, service)
	if err != nil || plan.Signal != "disk" || !strings.Contains(plan.Playbook, "df, -h") || plan.Executable || plan.RepairPlaybook != "" {
		t.Fatalf("disk inspection plan: %+v, %v", plan, err)
	}
	training.Evidence = nil
	plan, err = remediationFor(training, service)
	if err != nil || plan.Executable || plan.Kind != "inspect-only" {
		t.Fatalf("unproven training fault: %+v, %v", plan, err)
	}
	for _, unit := range []string{"nginx.service;touch /tmp/x", "../../bad.service", ""} {
		if _, err := remediationFor(core.Incident{Host: "web-01", Unit: unit, Status: "analyzed"}, service); err == nil {
			t.Fatalf("accepted unsafe unit %q", unit)
		}
	}
}

func TestGeneratedPlaybookUsesReviewedFingerprint(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("kiki-node-01", "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	journal := `{"_HOSTNAME":"kiki-node-01","UNIT":"kiki-demo-fault-network.service","PRIORITY":"3","MESSAGE":"training service failed"}`
	if _, err := store.Ingest(strings.NewReader(journal), "journal", "kiki-node-01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Correlate(); err != nil {
		t.Fatal(err)
	}
	incident := store.List()[0]
	if _, err := store.Diagnose(incident.ID); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	service := &runbookService{store: store, execution: true, busy: make(chan struct{}, 1)}
	service.invoke = func(_ context.Context, _ core.Incident, mode string) ([]byte, error) {
		if mode == "list" {
			return []byte("    hosts (1):\n      kiki-node-01\n"), nil
		}
		return []byte("ok"), nil
	}
	plan, err := remediationFor(incident, service)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := service.inventoryFor(incident)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := playbookFingerprint([]byte(plan.Playbook), inventory)
	if _, err := service.runWithPlaybook(context.Background(), incident, "check", []byte(plan.Playbook), "generated-kiki-demo-fault-clear", "wrong"); err == nil {
		t.Fatal("changed preview accepted")
	}
	check, err := service.runWithPlaybook(context.Background(), incident, "check", []byte(plan.Playbook), "generated-kiki-demo-fault-clear", fingerprint)
	if err != nil || check.ExitCode != 0 {
		t.Fatalf("generated check: %+v %v", check, err)
	}
	if err := store.Approve(incident.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	run, err := service.runWithPlaybook(context.Background(), incident, "execute", []byte(plan.Playbook), "generated-kiki-demo-fault-clear", fingerprint)
	if err != nil || run.Runbook != "generated-kiki-demo-fault-clear" || run.Fingerprint != check.Fingerprint {
		t.Fatalf("generated execute: %+v %v", run, err)
	}
	incident, _ = store.Get(incident.ID)
	if _, err := service.runWithPlaybook(context.Background(), incident, "execute", []byte(plan.Playbook), "generated-kiki-demo-fault-clear", fingerprint); err == nil {
		t.Fatal("repeat execution accepted")
	}
}
