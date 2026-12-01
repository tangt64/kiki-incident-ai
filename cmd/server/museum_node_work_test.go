package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
)

func TestMuseumAndAutopilotShareNodeWork(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	addNode := func(host, address string) core.RegisteredNode {
		t.Helper()
		n, err := store.RegisterNode(host, address)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	addNode("auto-a", "192.0.2.11")
	alias := addNode("museum-a", "192.0.2.11")
	other := addNode("museum-b", "192.0.2.12")
	if _, err := store.Ingest(strings.NewReader(`{"_HOSTNAME":"auto-a","UNIT":"fixture.service","PRIORITY":"3","MESSAGE":"fixture.service: Failed with result 'exit-code'."}`), "journal", "auto-a", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Correlate(); err != nil {
		t.Fatal(err)
	}
	i := store.List()[0]
	if _, err := store.Diagnose(i.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(i.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	i, _ = store.Get(i.ID)
	runner := newRunbookService(store)
	runner.execution = true
	plan, err := remediationFor(i, runner)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := runner.inventoryFor(i)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AuthorizeAutoRemediation(i.ID, playbookFingerprint([]byte(plan.RepairPlaybook), inv), "admin"); err != nil {
		t.Fatal(err)
	}
	settings, err := openAutomationSettings(filepath.Join(dir, "automation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.save(automationConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	autoCheck, autoExecute := make(chan struct{}), make(chan struct{})
	autoStarted := make(chan string, 2)
	waitRelease := func(c context.Context, ch <-chan struct{}) error {
		select {
		case <-ch:
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	runner.invoke = func(ctx context.Context, _ core.Incident, mode string) ([]byte, error) {
		switch mode {
		case "list":
			return []byte("    hosts (1):\n      auto-a\n"), nil
		case "check":
			autoStarted <- mode
			return []byte("ok"), waitRelease(ctx, autoCheck)
		case "execute":
			autoStarted <- mode
			return []byte("ok"), waitRelease(ctx, autoExecute)
		default:
			return []byte("ok"), nil
		}
	}
	m, err := openMuseum(filepath.Join(dir, "museum.json"), store, &sshCredentialStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.ctx, m.enabled, m.image = ctx, true, "sha256:"+strings.Repeat("a", 64)
	asset, err := m.importVersion("", "fixture", "", "shell", "test.sh", "import", "admin", []codegen.ProjectFile{{Path: "test.sh", Content: "#!/bin/sh\nprintf fixture\n"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.data.Assets[0].Versions[0].Published = true
	releases := map[string]chan struct{}{}
	addJob := func(node core.RegisteredNode) museumJob {
		t.Helper()
		inv := museumInventory{ID: museumID(), Name: node.Host, NodeIDs: []string{node.ID}}
		template := museumTemplate{ID: museumID(), Name: node.Host, AssetID: asset.ID, AssetVersion: 1, InventoryID: inv.ID}
		m.data.Inventories = append(m.data.Inventories, inv)
		m.data.Templates = append(m.data.Templates, template)
		snapshot, err := m.snapshot(m.data, template.ID)
		if err != nil {
			t.Fatal(err)
		}
		j := museumJob{ID: museumID(), TemplateID: template.ID, Snapshot: snapshot, Fingerprint: snapshot.Fingerprint, Status: "approved", ApprovedBy: "admin", ApprovedAt: time.Now(), UpdatedAt: time.Now()}
		m.data.Jobs = append(m.data.Jobs, j)
		releases[j.ID] = make(chan struct{})
		return j
	}
	first, parallel, queued := addJob(alias), addJob(other), addJob(alias)
	museumStarted := make(chan string, 3)
	m.invoke = func(ctx context.Context, j museumJob, _ string) (string, int, []museumPlanChange, error) {
		museumStarted <- j.ID
		return "ok", 0, nil, waitRelease(ctx, releases[j.ID])
	}
	mux := http.NewServeMux()
	m.register(mux)
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{ID: "operator", Role: "operator"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	check := func(j museumJob) {
		request("POST", "/api/museum/jobs/"+j.ID+"/check", `{"fingerprint":"`+j.Fingerprint+`"}`, 202)
	}
	await := func(ch <-chan string, want string) {
		t.Helper()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("started %s, expected %s", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("never started %s", want)
		}
	}
	waitStatus := func(owner, waiter string) {
		t.Helper()
		for ctx.Err() == nil {
			for _, row := range store.NodeWorkStatus() {
				if row.Kind == owner && len(row.Waiters) > 0 && row.Waiters[0].Kind == waiter {
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("never saw %s waiting on %s: %+v", waiter, owner, store.NodeWorkStatus())
	}
	check(first)
	await(museumStarted, first.ID)
	c := &conversationCoordinator{store: store, runbooks: runner, automation: settings, autopilot: &autopilotRuntime{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.round(ctx, "local test", []core.NodeInspection{{Host: "auto-a", Status: "critical", At: time.Now().UTC()}})
	}()
	waitStatus("museum-check", "autopilot-recovery")
	check(parallel)
	await(museumStarted, parallel.ID)
	close(releases[first.ID])
	await(autoStarted, "check")
	check(queued)
	waitStatus("autopilot-recovery", "museum-check")
	var detail struct {
		WaitingTargets []string `json:"waiting_targets"`
	}
	if err := json.Unmarshal(request("GET", "/api/museum/jobs/"+queued.ID, "", 200), &detail); err != nil || len(detail.WaitingTargets) != 1 || detail.WaitingTargets[0] != alias.Host {
		t.Fatalf("waiting job metadata: %+v, %v", detail, err)
	}
	close(autoCheck)
	await(autoStarted, "execute")
	waitStatus("autopilot-recovery", "museum-check")
	select {
	case got := <-museumStarted:
		t.Fatalf("same node started concurrently: %s", got)
	default:
	}
	close(autoExecute)
	await(museumStarted, queued.ID)
	close(releases[queued.ID])
	close(releases[parallel.ID])
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("autopilot did not finish")
	}
	for ctx.Err() == nil && len(store.NodeWorkStatus()) != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if left := store.NodeWorkStatus(); len(left) != 0 {
		t.Fatalf("work leaked after completion: %+v", left)
	}
	if i, _ := store.Get(i.ID); len(i.RunbookRuns) != 2 || i.RunbookRuns[1].ExitCode != 0 {
		t.Fatalf("autopilot execution did not complete: %+v", i.RunbookRuns)
	}
}
