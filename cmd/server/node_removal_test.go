package main

import (
	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeRemovalCleansConnectionsAndBlocksBusyWork(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RegisterNode("remove-test", "192.168.99.10")
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := openSSHCredentials(filepath.Join(dir, "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = credentials.save("remove-test", sshCredential{User: "lab", Password: "temporary"}); err != nil {
		t.Fatal(err)
	}
	targets := &collector.TargetRegistry{Path: filepath.Join(dir, "targets.json")}
	if _, err = targets.Add(collector.TargetInput{Name: "test", Host: "remove-test", Address: "192.168.99.10", Scheme: "http", Port: 19531}); err != nil {
		t.Fatal(err)
	}
	installer := newNodeInstaller(store, credentials, filepath.Join(dir, "jobs.json"))
	installer.jobs["remove-test"] = nodeInstall{Host: "remove-test", Status: "completed"}
	if _, err = store.IngestGateway(strings.NewReader(`{"MESSAGE":"service failed","UNIT":"example.service","PRIORITY":"3"}`), "test", "remove-test", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Correlate(); err != nil {
		t.Fatal(err)
	}
	previousIncidents := len(store.List())
	runbooks := newRunbookService(store)
	runbooks.workflow = make(chan struct{}, 1)
	observability := newObservabilityExecutor(store, "admin")
	observability.path = filepath.Join(dir, "obs.json")
	mux := http.NewServeMux()
	registerNodeRemoval(mux, store, credentials, installer, targets, runbooks, observability, "admin")
	request := func(token string) int {
		r := httptest.NewRequest("DELETE", "/api/nodes/remove-test", nil)
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	if code := request("reader"); code != 403 {
		t.Fatalf("authorization %d", code)
	}
	runbooks.busy <- struct{}{}
	if code := request("admin"); code != 409 {
		t.Fatalf("busy %d", code)
	}
	<-runbooks.busy
	job := installer.jobs["remove-test"]
	job.Status = "running"
	installer.jobs[job.Host] = job
	if code := request("admin"); code != 409 {
		t.Fatalf("install busy %d", code)
	}
	job.Status = "completed"
	installer.jobs[job.Host] = job
	if code := request("admin"); code != 200 {
		t.Fatalf("delete %d", code)
	}
	if len(store.Nodes()) != 0 || credentials.get("remove-test").User != "" || installer.jobs[job.Host].Status != "removed" {
		t.Fatal("incomplete cleanup")
	}
	list, err := targets.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("targets %+v %v", list, err)
	}
	if len(store.List()) != previousIncidents {
		t.Fatal("incident history removed")
	}
	if code := request("admin"); code != 200 {
		t.Fatalf("retry %d", code)
	}
	reopened, err := core.Open(filepath.Join(dir, "data.json"))
	if err != nil || len(reopened.Nodes()) != 0 {
		t.Fatalf("persisted removal %v", err)
	}
	if _, err = reopened.IngestGateway(strings.NewReader(`{"MESSAGE":"service failed","UNIT":"example.service","PRIORITY":"3"}`), "late", "remove-test", 1); err != nil {
		t.Fatal(err)
	}
	if len(reopened.Nodes()) != 0 {
		t.Fatal("late ingestion resurrected node")
	}
	if _, err = reopened.RegisterNode("remove-test", "192.168.99.11"); err != nil {
		t.Fatal(err)
	}
	if len(reopened.Nodes()) != 1 || reopened.IsNodeRemoved("remove-test") {
		t.Fatal("explicit registration failed")
	}
}
