package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestDemoRunbookRequiresCheckAndApproval(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("kiki-node-01", "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	journal := `{"_HOSTNAME":"kiki-node-01","UNIT":"kiki-demo-fault-agent.service","PRIORITY":"3","MESSAGE":"training failure"}`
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
	playbook := filepath.Join(dir, "runbook.yml")
	if err := os.WriteFile(playbook, []byte("playbook"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	service := &runbookService{store: store, playbook: playbook, execution: true, busy: make(chan struct{}, 1)}
	service.invoke = func(_ context.Context, _ core.Incident, mode string) ([]byte, error) {
		calls++
		if mode == "list" {
			return []byte("    hosts (1):\n      kiki-node-01\n"), nil
		}
		return []byte("ok"), nil
	}
	if _, err := service.run(context.Background(), incident, "execute"); err == nil {
		t.Fatal("execution before approval was allowed")
	}
	check, err := service.run(context.Background(), incident, "check")
	if err != nil || check.ExitCode != 0 || calls != 3 {
		t.Fatalf("check: %+v, %v, calls=%d", check, err, calls)
	}
	if err := store.Approve(incident.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	run, err := service.run(context.Background(), incident, "execute")
	if err != nil || run.ExitCode != 0 || calls != 4 {
		t.Fatalf("execute: %+v, %v, calls=%d", run, err, calls)
	}
	incident, _ = store.Get(incident.ID)
	if _, err := service.run(context.Background(), incident, "execute"); err == nil {
		t.Fatal("repeat execution without new check was allowed")
	}
	if err := os.WriteFile(playbook, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.run(context.Background(), incident, "execute"); err == nil {
		t.Fatal("changed playbook was allowed")
	}
}

func TestRunbookRejectsMissingInventoryTarget(t *testing.T) {
	if singleHostSelected("  hosts (0):\n", "kiki-node-01") {
		t.Fatal("zero hosts accepted")
	}
	if singleHostSelected("  hosts (1):\n    kiki-node-02\n", "kiki-node-01") {
		t.Fatal("different host accepted")
	}
	if !singleHostSelected("    hosts (1):\n      kiki-node-01\n", "kiki-node-01") {
		t.Fatal("single exact host rejected")
	}
}

func TestInventoryUsesRegisteredNodeAddress(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("kiki-node-01", "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	credentials, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := credentials.save("kiki-node-01", sshCredential{User: "rocky", Password: "test-password", Port: 2222}); err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store, credentials: credentials}
	content, err := service.inventoryFor(core.Incident{Host: "kiki-node-01"})
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		All struct {
			Hosts map[string]map[string]string `json:"hosts"`
		} `json:"all"`
	}
	if err := json.Unmarshal(content, &inventory); err != nil {
		t.Fatal(err)
	}
	if len(inventory.All.Hosts) != 1 || inventory.All.Hosts["kiki-node-01"]["ansible_host"] != "192.0.2.11" || inventory.All.Hosts["kiki-node-01"]["ansible_user"] != "rocky" || inventory.All.Hosts["kiki-node-01"]["ansible_password"] != "test-password" || inventory.All.Hosts["kiki-node-01"]["ansible_port"] != "2222" {
		t.Fatalf("unexpected inventory: %s", content)
	}
	service.connection = "local"
	if _, err := service.inventoryFor(core.Incident{Host: "kiki-node-01"}); err == nil {
		t.Fatal("local connection accepted for remote address")
	}
}

func TestDemoRunbookRejectsUnapprovedTargets(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: store}
	for _, incident := range []core.Incident{
		{Host: "demo-kiki-node-01", Unit: "kiki-demo-fault-agent.service", Status: "analyzed"},
		{Host: "kiki-node-01,*", Unit: "kiki-demo-fault-agent.service", Status: "analyzed"},
		{Host: "kiki-node-01", Unit: "sshd.service", Status: "analyzed"},
	} {
		if err := service.eligible(incident); err == nil {
			t.Fatalf("unexpected eligible incident: %+v", incident)
		}
	}
}
