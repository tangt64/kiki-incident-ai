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

	"kiki-incident-ai/internal/universal"
)

func universalTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

func universalFixture(t *testing.T) (*universalRuntime, *recoveryFixture) {
	t.Helper()
	t.Setenv("INCIDENT_UNIVERSAL_EXECUTION_ENABLED", "true")
	f := newRecoveryFixture(t, "root", "rootful", "root")
	if err := f.o.credentials.save("node", sshCredential{User: "root"}); err != nil {
		t.Fatal(err)
	}
	llm, _ := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	u, err := newUniversalRuntime(filepath.Join(t.TempDir(), "universal.json"), f.o, nil, f.runtime.provider.automation, llm)
	if err != nil {
		t.Fatal(err)
	}
	u.policy = universal.Policy{Enabled: true, AutoRepair: true, Targets: []string{"node:node"}, RepairPatterns: []string{"kiki-lab-*.service"}, IntervalSeconds: 60, CooldownSeconds: 300}
	u.engine.Wait = func(context.Context, time.Duration) error { return nil }
	return u, f
}
func TestUniversalLinuxFixedToolsAndCurrentIdentity(t *testing.T) {
	u, f := universalFixture(t)
	executed := false
	f.o.remote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		input := decodeRecoveryCommand(t, args[0])
		op := input["operation"].(string)
		if op == "discover" {
			return []byte(`["kiki-lab-http.service","not a valid;unit","sshd.service"]`), nil
		}
		if op == "restart" {
			if !strings.HasPrefix(args[0], "python3 ") {
				t.Fatal("root should not use sudo")
			}
			executed = true
			return []byte(`{"executed":true}`), nil
		}
		state := "failed"
		if executed {
			state = "healthy"
		}
		return json.Marshal(map[string]any{"diagnostics_status": "complete", "state": state, "identity": "machine:unit:path", "facts": map[string]string{"ActiveState": state, "LoadState": "loaded"}})
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		var input struct {
			Evidence universal.Evidence `json:"evidence"`
			Actions  []string           `json:"allowed_actions"`
		}
		_ = json.Unmarshal([]byte(request.Messages[1].Content), &input)
		action := "hold"
		for _, a := range input.Actions {
			if a == "restart" || a == "inspect" {
				action = a
			}
		}
		b, _ := json.Marshal(universal.Choice{EvidenceID: input.Evidence.ID, Action: action, Reason: "failed service"})
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
	}))
	defer model.Close()
	_ = u.llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "local-contract-fixture"})
	if err := u.engine.Run(universalTestContext(t)); err != nil {
		t.Fatal(err)
	}
	l, _ := u.engine.Snapshot()
	if !executed || len(l.Records) != 2 || l.Records[0].State != "recovered" || l.Records[1].State == "recovered" {
		t.Fatalf("%+v", l.Records)
	}
	target := u.targets()[0]
	_ = f.o.credentials.save("node", sshCredential{User: "changed"})
	if u.current(target) {
		t.Fatal("changed credentials reused old target binding")
	}
	reopened, err := newUniversalRuntime(u.path, f.o, nil, u.automation, u.llm)
	if err != nil {
		t.Fatal(err)
	}
	persisted, _ := reopened.engine.Snapshot()
	if len(persisted.Attempts) != 1 {
		t.Fatal("attempt persistence lost")
	}
	// Reload the actual disk ledger after a credential rotation, then make the
	// same physical service fail again. It must not receive a second restart.
	executed = false
	if err := reopened.engine.Run(universalTestContext(t)); err != nil {
		t.Fatal(err)
	}
	if executed {
		t.Fatal("credential rotation and disk reload bypassed retry budget")
	}
	assertPrivateSSHFile(t, u.path)
	if len(f.o.store.List()) == 0 || len(f.o.store.RecentAgentMessages(100)) == 0 {
		t.Fatal("universal result not linked to Incident/feed")
	}
	for _, incident := range f.o.store.List() {
		if incident.Status == "resolved" {
			t.Fatal("runtime-only checks auto-resolved Incident")
		}
	}
}
func TestUniversalCloudReadOnlyProvider(t *testing.T) {
	for _, provider := range []string{"kubernetes", "openstack"} {
		t.Run(provider, func(t *testing.T) {
			u, _ := universalFixture(t)
			writes := 0
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" && r.URL.Path != "/v3/auth/tokens" {
					writes++
				}
				switch r.URL.Path {
				case "/api/v1/nodes":
					w.Write([]byte(`{"items":[{"metadata":{"name":"worker","uid":"uid-1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`))
				case "/v3/auth/tokens":
					w.Header().Set("X-Subject-Token", "fixture-token")
					_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{"catalog": []any{map[string]any{"type": "compute", "endpoints": []any{map[string]any{"interface": "public", "url": server.URL + "/v2.1"}}}}}})
				case "/v2.1/servers/detail":
					w.Write([]byte(`{"servers":[{"id":"vm-1","name":"worker","status":"ACTIVE"}]}`))
				default:
					http.Error(w, "not permitted", 403)
				}
			}))
			defer server.Close()
			c := cloudCluster{ID: "test", Name: "fixture", Provider: provider, Endpoint: server.URL, Interface: "public", Token: "readonly", AuthMethod: "application_credential", AppCredentialID: "fixture", AppCredentialSecret: "fixture"}
			if provider == "openstack" {
				c.Endpoint += "/v3"
			}
			u.clusters = &clusterRegistry{items: []cloudCluster{c}}
			var target universal.Target
			for _, v := range u.targets() {
				if v.Provider == provider {
					target = v
				}
			}
			p := universalCloud{u}
			resources, err := p.Discover(universalTestContext(t), target)
			if err != nil || len(resources) != 1 {
				t.Fatal(resources, err)
			}
			e, err := p.Inspect(universalTestContext(t), resources[0], "status")
			if err != nil || e.State != "healthy" {
				t.Fatal(e, err)
			}
			if p.Execute(universalTestContext(t), resources[0], "restart", e) == nil || len(p.Actions(resources[0])) != 0 || writes != 0 {
				t.Fatal("cloud adapter mutated resources")
			}
		})
	}
}
func TestUniversalPolicyRBACAndPersistence(t *testing.T) {
	u, _ := universalFixture(t)
	u.policy.Enabled = false
	mux := http.NewServeMux()
	registerUniversal(mux, u, universalTestContext(t))
	for _, role := range []string{"viewer", "operator", "admin"} {
		req := httptest.NewRequest("PUT", "/api/universal/policy", strings.NewReader(`{"enabled":false,"auto_repair":false,"targets":[],"repair_patterns":[],"interval_seconds":60,"cooldown_seconds":300}`))
		req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{ID: "test", Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		want := 403
		if role == "admin" {
			want = 200
		}
		if w.Code != want {
			t.Fatal(role, w.Code, w.Body.String())
		}
	}
}

func TestUniversalEmergencyStopPersists(t *testing.T) {
	u, _ := universalFixture(t)
	mux := http.NewServeMux()
	registerUniversal(mux, u, universalTestContext(t))
	ctx, cancel := context.WithCancel(universalTestContext(t))
	u.cancel = cancel
	u.job = true
	req := httptest.NewRequest("POST", "/api/universal/stop", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{ID: "admin", Role: "admin"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 200 || ctx.Err() == nil || u.get().Enabled {
		t.Fatal("stop did not cancel", w.Code)
	}
	reopened, err := newUniversalRuntime(u.path, u.observer, nil, u.automation, u.llm)
	if err != nil || reopened.get().Enabled || reopened.get().AutoRepair {
		t.Fatal("stop not durable", err)
	}
}
func TestUniversalLinuxBlocksKnownCausesAndCriticalUnits(t *testing.T) {
	p := universalLinux{}
	r := universal.Resource{Name: "app.service"}
	for _, signal := range []string{"permission_denied", "storage_exhausted", "memory_exhausted", "port_conflict", "configuration_error"} {
		v := universal.Evidence{Tool: "diagnostics", DiagnosticsStatus: "complete", State: "failed", Facts: map[string]string{"LoadState": "loaded", "DiagnosticSignals": signal}}
		if p.Permitted(r, v, "restart") {
			t.Fatal(signal)
		}
	}
	if len(p.Actions(universal.Resource{Name: "sshd.service"})) != 0 {
		t.Fatal("critical unit restart exposed")
	}
}

func TestUniversalReadViewHidesCredentialBindings(t *testing.T) {
	u, _ := universalFixture(t)
	target := u.targets()[0]
	u.engine.Restore(universal.Ledger{Records: []universal.Record{{Resource: universal.Resource{Target: target, Name: "lab.service", ID: "lab.service"}}}})
	mux := http.NewServeMux()
	registerUniversal(mux, u, universalTestContext(t))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/universal", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), target.Scope) {
		t.Fatal("private execution binding exposed")
	}
}

func TestUniversalLinuxRequiresCompletedJournalQuery(t *testing.T) {
	p := universalLinux{}
	r := universal.Resource{ID: "lab.service", Name: "lab.service"}
	for _, state := range []string{"", "failed", "truncated", "invalid", "complete"} {
		e := universal.Evidence{Tool: "diagnostics", State: "failed", DiagnosticsStatus: state, Facts: map[string]string{"LoadState": "loaded", "DiagnosticSignals": "no_classified_signal"}}
		if got := p.Permitted(r, e, "restart"); got != (state == "complete") {
			t.Fatalf("diagnostics=%q permitted=%v", state, got)
		}
	}
}
