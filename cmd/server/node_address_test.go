package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
)

func TestNodeAddressUpdateAlsoUpdatesJournalTarget(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node01", "old.example.com"); err != nil {
		t.Fatal(err)
	}
	targets := &collector.TargetRegistry{Path: filepath.Join(dir, "targets.json")}
	target, err := targets.Add(collector.TargetInput{Name: "node01", Host: "node01", Address: "old.example.com", Scheme: "https", Port: 19531})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerNodeAddress(mux, store, &nodeInstaller{jobs: map[string]nodeInstall{}}, targets, "admin")
	request := func(token, address string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/api/nodes/node01/address", strings.NewReader(`{"address":"`+address+`"}`))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := request("viewer", "new.example.com"); w.Code != 403 {
		t.Fatalf("viewer: %d", w.Code)
	}
	if w := request("admin", "new.example.com"); w.Code != 200 {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	list, err := targets.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != target.ID || list[0].URL != "https://new.example.com:19531" {
		t.Fatalf("targets: %+v", list)
	}
	if w := request("admin", "bad/path"); w.Code != 400 {
		t.Fatalf("invalid: %d", w.Code)
	}
	if nodes := store.Nodes(); len(nodes) != 1 || nodes[0].Address != "new.example.com" {
		t.Fatalf("nodes: %+v", nodes)
	}
}
