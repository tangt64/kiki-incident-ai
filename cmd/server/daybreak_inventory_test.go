package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestDaybreakInventoryParallelWaitAndRetry(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	inv := museumInventory{ID: "fixture", Name: "시험 인벤토리"}
	byAddr := map[string]string{}
	byHost := map[string]string{}
	wait := map[string]chan struct{}{}
	policy := daybreakPolicy{Enabled: true, CVEEnabled: true, IntervalHours: 24}
	for i, h := range []string{"a", "b", "c", "d", "e", "excluded", "other"} {
		addr := fmt.Sprintf("192.0.2.%d", i+20)
		n, err := store.RegisterNode(h, addr)
		if err != nil {
			t.Fatal(err)
		}
		if h != "other" {
			inv.NodeIDs = append(inv.NodeIDs, n.ID)
		}
		if i < 5 {
			policy.Hosts = append(policy.Hosts, h)
		}
		byAddr[addr], byHost[h] = h, n.ID
		wait[h] = make(chan struct{}, 2)
	}
	m := &museumService{data: museumData{Inventories: []museumInventory{inv}}}
	day, err := openDaybreak(filepath.Join(dir, "daybreak.json"), store, &sshCredentialStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	day.disk.Policy = policy
	count := map[string]int{}
	var mu sync.Mutex
	entered := make(chan string, 12)
	day.remote = func(ctx context.Context, address string, _ sshCredential, _ ...string) ([]byte, error) {
		h := byAddr[address]
		mu.Lock()
		count[h]++
		call := count[h]
		mu.Unlock()
		entered <- h
		select {
		case <-wait[h]:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if h == "c" && call == 1 {
			return nil, errors.New("fixture SSH failure")
		}
		return []byte(`{"cve_scan":{"state":"complete","total":1},"findings":[],"checks":[]}`), nil
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	block, err := store.AcquireNodeWork(ctx, "museum-a", "192.0.2.20:22", "museum-execute")
	if err != nil {
		t.Fatal(err)
	}
	defer block()
	mux := http.NewServeMux()
	day.registerInventoryRuns(mux, m, ctx)
	const base = "/api/daybreak/inventory-runs"
	request := func(method, path, actor, body string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: actor}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	parseRun := func(b []byte) daybreakInventoryRun {
		t.Helper()
		var run daybreakInventoryRun
		if err := json.Unmarshal(b, &run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	poll := func(id string, predicate func(daybreakInventoryRun) bool) daybreakInventoryRun {
		t.Helper()
		for ctx.Err() == nil {
			r := parseRun(request("GET", base+"/"+id, "viewer", "", 200))
			if predicate(r) {
				return r
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("run did not reach expected state")
		return daybreakInventoryRun{}
	}
	take := func() string {
		t.Helper()
		select {
		case h := <-entered:
			return h
		case <-ctx.Done():
			t.Fatal("node did not start scanning")
			return ""
		}
	}
	assertIdle := func() {
		t.Helper()
		select {
		case h := <-entered:
			t.Fatalf("unexpected additional scan: %s", h)
		case <-time.After(30 * time.Millisecond):
		}
	}
	request("POST", base, "operator", `{"inventory_id":"fixture"}`, 403)
	request("POST", base, "admin", `{"inventory_id":"fixture","node_ids":["`+byHost["other"]+`"]}`, 409)
	first := parseRun(request("POST", base, "admin", `{"inventory_id":"fixture"}`, 202))
	poll(first.ID, func(r daybreakInventoryRun) bool { return r.Nodes[0].State == "waiting" })
	started := []string{take(), take(), take()}
	for _, h := range started {
		if h == "a" || h == "excluded" {
			t.Fatalf("unavailable target was scanned: %s", h)
		}
	}
	assertIdle()
	wait[started[0]] <- struct{}{}
	remaining := take()
	if remaining == "a" || remaining == "excluded" {
		t.Fatalf("wrong next target: %s", remaining)
	}
	block()
	assertIdle()
	for _, h := range append(started[1:], remaining) {
		wait[h] <- struct{}{}
	}
	if h := take(); h != "a" {
		t.Fatalf("wrong unblocked target: %s", h)
	}
	wait["a"] <- struct{}{}
	first = poll(first.ID, func(r daybreakInventoryRun) bool { return r.State == "completed" })
	if first.Nodes[2].State != "failed" || first.Nodes[5].State != "skipped" {
		t.Fatalf("wrong terminal states: %+v", first.Nodes)
	}
	retry := parseRun(request("POST", base+"/"+first.ID+"/retry", "admin", "{}", 202))
	if retry.RetryOf != first.ID || len(retry.Nodes) != 1 || retry.Nodes[0].Host != "c" || take() != "c" {
		t.Fatalf("retry included a non-failing host: %+v", retry)
	}
	wait["c"] <- struct{}{}
	poll(retry.ID, func(r daybreakInventoryRun) bool { return r.State == "completed" })
	request("POST", base+"/"+retry.ID+"/retry", "admin", "{}", 409)
	selected := parseRun(request("POST", base, "admin", `{"inventory_id":"fixture","node_ids":["`+byHost["b"]+`"]}`, 202))
	if len(selected.Nodes) != 1 || take() != "b" {
		t.Fatal("selected scan dispatched another node")
	}
	wait["b"] <- struct{}{}
	poll(selected.ID, func(r daybreakInventoryRun) bool { return r.State == "completed" })
	reopened, err := openDaybreak(day.path, store, &sshCredentialStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := reopened.inventoryRunStatus(retry.ID)
	if !ok || r.State != "completed" || r.Nodes[0].CVETotal != 1 {
		t.Fatalf("run not persisted: %+v", r)
	}
}
