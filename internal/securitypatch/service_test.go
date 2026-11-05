package securitypatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fixture struct {
	s                                *Service
	mux                              *http.ServeMux
	server                           *httptest.Server
	mu                               sync.Mutex
	status, mode, lastActor, receipt string
	fail                             bool
	writes                           int
	held                             atomic.Int32
	address                          atomic.Value
}

func setup(t *testing.T, enabled bool) *fixture {
	t.Helper()
	f := &fixture{status: "awaiting-approval", mode: "operator"}
	f.address.Store("127.0.0.1:22")
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		expected := strings.Repeat("r", 64)
		if r.Method == "POST" {
			expected = strings.Repeat("c", 64)
		}
		if r.Header.Get("Authorization") != "Bearer "+expected {
			t.Error("wrong credential scope")
			w.WriteHeader(401)
			return
		}
		view := func() map[string]any {
			h := sha256.Sum256([]byte("127.0.0.1:22"))
			return map[string]any{"schemaVersion": 1, "available": true, "executionEnabled": false, "id": "patch-demo", "planHash": testHash, "mode": f.mode, "status": f.status, "targets": []map[string]string{{"id": "component-1", "nodeId": "node-registered", "workKeyDigest": hex.EncodeToString(h[:])}}}
		}
		if r.Method == "GET" {
			if r.URL.Path == "/v1/capabilities" {
				_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "executionEnabled": true})
				return
			}
			_ = json.NewEncoder(w).Encode(view())
			return
		}
		var input map[string]string
		_ = json.NewDecoder(r.Body).Decode(&input)
		f.writes++
		if strings.HasSuffix(r.URL.Path, "/verify-original") {
			_ = json.NewEncoder(w).Encode(map[string]any{"verifiedOriginal": true, "planHash": testHash})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/approval") {
			f.lastActor = input["actor"]
			f.receipt = "receipt-" + input["action"]
			if input["action"] == "apply" {
				f.status = "approved"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"job": view(), "receipt": map[string]any{"id": f.receipt, "action": input["action"], "expiresAt": time.Now().Add(time.Hour)}})
			return
		}
		if input["receiptId"] != f.receipt {
			t.Error("missing bound receipt ID")
			w.WriteHeader(409)
			return
		}
		if f.fail {
			f.status = "needs-review"
			w.WriteHeader(409)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/rollback") {
			f.status = "rolled-back"
		} else {
			f.status = "completed"
		}
		_ = json.NewEncoder(w).Encode(view())
	}))
	callbacks := Callbacks{Actor: func(r *http.Request) Actor {
		role := r.Header.Get("X-Test-Role")
		return Actor{ID: "verified-user", Label: "Operator", Role: role}
	}, Resolve: func(targets []PatchTarget) ([]Target, error) {
		return []Target{{Host: "node-registered", WorkKey: f.address.Load().(string)}}, nil
	}, Acquire: func(context.Context, string, string, string) (func(), error) {
		f.held.Add(1)
		return func() { f.held.Add(-1) }, nil
	}}
	var e error
	f.s, e = New(Config{URL: f.server.URL, ReadToken: strings.Repeat("r", 64), ControlToken: strings.Repeat("c", 64), StatePath: filepath.Join(t.TempDir(), "controller.json"), ExecutionEnabled: enabled}, callbacks)
	if e != nil {
		t.Fatal(e)
	}
	f.mux = http.NewServeMux()
	f.s.Register(f.mux)
	t.Cleanup(func() { f.s.Close(); f.server.Close() })
	return f
}
func (f *fixture) request(method, path, body, role string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Test-Role", role)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}
func body(action string) string {
	return `{"planHash":"` + testHash + `","action":"` + action + `","reason":"reviewed"}`
}
func (f *fixture) approve(t *testing.T, action string) {
	t.Helper()
	w := f.request("POST", "/api/security-patches/patch-demo/approval", body(action), "admin")
	if w.Code != 200 {
		t.Fatalf("approve %s: %d %s", action, w.Code, w.Body.String())
	}
}
func (f *fixture) wait(t *testing.T, status string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.s.mu.Lock()
		r := f.s.state.Jobs["patch-demo"]
		done := r != nil && r.Status == status && !f.s.running["patch-demo"]
		f.s.mu.Unlock()
		if done {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatalf("did not reach %s", status)
}
func TestPatchApprovalUsesAuthenticatedActorAndRejectsSpoofing(t *testing.T) {
	f := setup(t, true)
	for _, role := range []string{"viewer", "operator", ""} {
		w := f.request("POST", "/api/security-patches/patch-demo/approval", body("apply"), role)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	spoof := strings.TrimSuffix(body("apply"), "}") + `,"actor":"forged"}`
	if w := f.request("POST", "/api/security-patches/patch-demo/approval", spoof, "admin"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	f.approve(t, "apply")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lastActor != "Operator (verified-user)" {
		t.Fatal(f.lastActor)
	}
}
func TestPatchExecutionDisabledByDefaultAndSeparateFromApproval(t *testing.T) {
	f := setup(t, false)
	f.approve(t, "apply")
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if f.held.Load() != 0 {
		t.Fatal("execution acquired node lock")
	}
}
func TestPatchRequiresSeparateApprovalAndRejectsStalePlanOrChangedNodeScope(t *testing.T) {
	f := setup(t, true)
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 409 {
		t.Fatal(w.Code)
	}
	f.approve(t, "apply")
	f.address.Store("127.0.0.2:22")
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if f.held.Load() != 0 {
		t.Fatal("unapproved scope reached lock")
	}
}
func TestPatchCompletesUnderSharedNodeLeaseAndSeparateRollbackApproval(t *testing.T) {
	f := setup(t, true)
	f.approve(t, "apply")
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 202 {
		t.Fatal(w.Code)
	}
	f.wait(t, "completed")
	if f.held.Load() != 0 {
		t.Fatal("successful job retained lock")
	}
	if w := f.request("POST", "/api/security-patches/patch-demo/rollback", body("rollback"), "admin"); w.Code != 409 {
		t.Fatal("apply approval authorized rollback")
	}
	f.approve(t, "rollback")
	if w := f.request("POST", "/api/security-patches/patch-demo/rollback", body("rollback"), "admin"); w.Code != 202 {
		t.Fatal(w.Code)
	}
	f.wait(t, "rolled-back")
	if f.held.Load() != 0 {
		t.Fatal("rollback lock retained")
	}
}
func TestPatchUncertainFailureRetainsLeaseAndRollbackReusesIt(t *testing.T) {
	f := setup(t, true)
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	f.approve(t, "apply")
	_ = f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin")
	f.wait(t, "needs-review")
	if f.held.Load() != 1 {
		t.Fatal("uncertain job released node fence")
	}
	f.approve(t, "rollback")
	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	if w := f.request("POST", "/api/security-patches/patch-demo/rollback", body("rollback"), "admin"); w.Code != 202 {
		t.Fatal(w.Code)
	}
	f.wait(t, "rolled-back")
	if f.held.Load() != 0 {
		t.Fatal("resolved job retained lease")
	}
}
func TestPatchRestartRestoresUnresolvedLeaseBeforeAcceptingActions(t *testing.T) {
	f := setup(t, true)
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	f.approve(t, "apply")
	_ = f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin")
	f.wait(t, "needs-review")
	cfg, cb := f.s.config, f.s.callbacks
	f.s.Close()
	if f.held.Load() != 0 {
		t.Fatal("closed lease retained")
	}
	s, e := New(cfg, cb)
	if e != nil {
		t.Fatal(e)
	}
	f.s = s
	if f.held.Load() != 1 {
		t.Fatal("restart did not restore fence")
	}
	other, e := New(cfg, cb)
	if e == nil {
		other.Close()
		t.Fatal("second writer accepted")
	}
}
func TestPatchApprovalExpiresAndSimulationCannotExecute(t *testing.T) {
	f := setup(t, true)
	f.approve(t, "apply")
	f.s.mu.Lock()
	g := f.s.state.Jobs["patch-demo"].Grants["apply"]
	g.ExpiresAt = time.Now().Add(-time.Second)
	f.s.state.Jobs["patch-demo"].Grants["apply"] = g
	f.s.mu.Unlock()
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 409 {
		t.Fatal(w.Code)
	}
	f.approve(t, "apply")
	f.mu.Lock()
	f.mode = "simulation"
	f.mu.Unlock()
	if w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin"); w.Code != 409 {
		t.Fatal(w.Code)
	}
}
func TestPatchReadViewAndAuditExposeNoWorkerCredentialsOrNodeTransport(t *testing.T) {
	f := setup(t, true)
	f.approve(t, "apply")
	w := f.request("GET", "/api/security-patches", "", "viewer")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, secret := range []string{strings.Repeat("c", 64), strings.Repeat("r", 64), "work_key", "127.0.0.1:22", "receipt-apply"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("private metadata exposed")
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cache header missing")
	}
}
func TestPatchUnconfiguredControllerIsReadOnlyAndHasNoAutomaticWorkerCalls(t *testing.T) {
	s, e := New(Config{}, Callbacks{})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	mux := http.NewServeMux()
	s.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/security-patches/latest", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/security-patches/patch-demo/apply", strings.NewReader(body("apply"))))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestPatchRefusesPlaintextRemoteWorkerAndRedirects(t *testing.T) {
	_, e := New(Config{URL: "http://192.0.2.1:8098"}, Callbacks{})
	if e == nil {
		t.Fatal("remote HTTP accepted")
	}
	f := setup(t, true)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://example.invalid/leak", 307) }))
	defer redirect.Close()
	f.s.config.URL = redirect.URL
	w := f.request("GET", "/api/security-patches/latest", "", "viewer")
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
func TestPatchRegistryDriftAfterNodeGateIsFencedUntilOriginalStateProof(t *testing.T) {
	f := setup(t, true)
	f.approve(t, "apply")
	f.s.callbacks.Acquire = func(context.Context, string, string, string) (func(), error) {
		f.held.Add(1)
		f.address.Store("127.0.0.2:22")
		return func() { f.held.Add(-1) }, nil
	}
	w := f.request("POST", "/api/security-patches/patch-demo/apply", body("apply"), "admin")
	if w.Code != 202 {
		t.Fatal(w.Code)
	}
	f.wait(t, "needs-review")
	if f.held.Load() != 1 {
		t.Fatal("changed registry released fence")
	}
	f.mu.Lock()
	status := f.status
	f.mu.Unlock()
	if status != "approved" {
		t.Fatal("worker apply started despite registry change")
	}
	w = f.request("POST", "/api/security-patches/patch-demo/reconcile", body("apply"), "admin")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if f.held.Load() != 0 {
		t.Fatal("verified original state did not release fence")
	}
	f.s.mu.Lock()
	remaining := len(f.s.state.Jobs["patch-demo"].Grants)
	f.s.mu.Unlock()
	if remaining != 0 {
		t.Fatal("old approval survived reconciliation")
	}
	if w = f.request("POST", "/api/security-patches/patch-demo/approval", body("apply"), "admin"); w.Code != 409 {
		t.Fatal("old plan rebound to new node scope")
	}
}
func TestPatchSignedNodeMetadataMustMatchResolvedRegisteredHost(t *testing.T) {
	f := setup(t, true)
	f.s.callbacks.Resolve = func([]PatchTarget) ([]Target, error) {
		return []Target{{Host: "different-node", WorkKey: "127.0.0.1:22"}}, nil
	}
	w := f.request("POST", "/api/security-patches/patch-demo/approval", body("apply"), "admin")
	if w.Code != 409 {
		t.Fatal(w.Code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writes != 0 {
		t.Fatal("wrong node scope reached worker approval")
	}
}
