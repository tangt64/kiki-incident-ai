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

func TestNodeJournalTargetUsesRegisteredAddressAndIsIdempotent(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("kiki-node-03", "172.25.66.23"); err != nil {
		t.Fatal(err)
	}
	targets := &collector.TargetRegistry{Path: filepath.Join(t.TempDir(), "targets.json")}
	mux := http.NewServeMux()
	registerNodeJournalRoute(mux, store, targets)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/kiki-node-03/journal-target", strings.NewReader(`{"scheme":"http","port":19531}`))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusCreated && w.Code != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	list, err := targets.List()
	if err != nil || len(list) != 1 || list[0].Host != "kiki-node-03" || list[0].URL != "http://172.25.66.23:19531" {
		t.Fatalf("targets=%+v err=%v", list, err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/unregistered/journal-target", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unregistered node accepted: %d", w.Code)
	}
}
