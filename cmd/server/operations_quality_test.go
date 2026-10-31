package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNodeExecutionLaneSerializesEnginesAndCanCancelWaiting(t *testing.T) {
	store, _ := core.Open(t.TempDir() + "/data.json")
	runtime := newExecutionAgentRuntime(store)
	incident := core.Incident{Host: "node"}
	finish, err := runtime.beginContext(context.Background(), incident, "192.0.2.10", 22, "shell", "execute")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err = runtime.beginContext(ctx, incident, "192.0.2.10", 22, "ansible", "execute"); err == nil {
		t.Fatal("overlapping node execution")
	}
	other, err := runtime.beginContext(context.Background(), core.Incident{Host: "other"}, "192.0.2.11", 22, "ansible", "execute")
	if err != nil {
		t.Fatal(err)
	}
	other(nil)
	finish(nil)
	finish(nil)
	again, err := runtime.beginContext(context.Background(), incident, "192.0.2.10", 22, "opentofu", "execute")
	if err != nil {
		t.Fatal(err)
	}
	again(nil)
}
func TestAccessRolesExpiryAndApprovalIdentity(t *testing.T) {
	registry, _ := openTokenRegistry(t.TempDir() + "/tokens.json")
	expiry := time.Now().Add(time.Hour)
	_, viewer, _ := registry.createWithPolicy("reader", "viewer", &expiry)
	_, operator, _ := registry.createWithPolicy("operator-one", "operator", &expiry)
	_, admin, _ := registry.createWithPolicy("admin-one", "admin", &expiry)
	handler := apiAccess("root-secret", registry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var fields map[string]any
			json.NewDecoder(r.Body).Decode(&fields)
			if fields["engineer"] == "forged" {
				t.Fatal("untrusted approval name")
			}
		}
		if r.URL.Path == "/api/settings" && r.Header.Get("X-Incident-Token") != "root-secret" {
			http.Error(w, "admin required", 403)
			return
		}
		w.WriteHeader(200)
	}))
	request := func(method, path, token string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"engineer":"forged"}`))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if request("POST", "/api/incidents/i/approve", viewer) != 403 || request("GET", "/api/nodes", viewer) != 200 || request("POST", "/api/incidents/i/approve", operator) != 200 || request("GET", "/api/settings", operator) != 403 || request("GET", "/api/settings", admin) != 200 {
		t.Fatal("role enforcement failed")
	}
	if request("POST", "/api/nodes", operator) != 403 || request("POST", "/api/collectors/gatewayd", operator) != 403 {
		t.Fatal("operator granted node management access")
	}
	registry.mu.Lock()
	expired := time.Now().Add(-time.Second)
	registry.items[0].ExpiresAt = &expired
	registry.mu.Unlock()
	if request("GET", "/api/nodes", viewer) != 401 {
		t.Fatal("expired token accepted")
	}
	reopened, _ := openTokenRegistry(registry.path)
	if !reopened.valid(admin) {
		t.Fatal("role token lost on restart")
	}
}
