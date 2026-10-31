package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestMonitoringLiveUsesRegisteredSSHAndPreservesSourceFailure(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.12")
	calls := 0
	mux := http.NewServeMux()
	registerMonitoringLive(mux, store, nil, "admin", func(_ context.Context, address string, _ sshCredential, args ...string) ([]byte, error) {
		calls++
		if address != "192.0.2.12" || len(args) != 3 || args[0] != "python3" || args[2] != "'"+strings.ReplaceAll(monitoringReadScript, "'", "'\"'\"'")+"'" {
			t.Fatalf("unexpected remote query: %s %v", address, args)
		}
		return []byte(`{"memory_percent":{"data":{"result":[{"value":[123,"42.5"]}]}},"logs":{"error":"connection refused"}}`), nil
	})
	request := func(host, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/observability/live?host="+host, nil)
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := request("node-1", "viewer"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request("unknown", "admin"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if calls != 0 {
		t.Fatal("unauthorized or unknown target accessed SSH")
	}
	w := request("node-1", "admin")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "42.5") || !strings.Contains(w.Body.String(), "connection refused") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("live results must not be cached")
	}
}
