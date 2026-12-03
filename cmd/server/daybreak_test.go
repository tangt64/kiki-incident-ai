package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDaybreakReadOnlyScanAndPersistentChangeNotifications(t *testing.T) {
	s, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	s.RegisterNode("node-1", "10.0.0.1")
	creds := &sshCredentialStore{items: map[string]sshCredential{}}
	a := &agentActivityRegistry{store: s, credentials: creds}
	path := filepath.Join(t.TempDir(), "security.json")
	d, e := openDaybreak(path, s, creds, a)
	if e != nil {
		t.Fatal(e)
	}
	d.remote = func(ctx context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		if address != "10.0.0.1" || len(args) != 3 || args[0] != "python3" || args[1] != "-c" || !strings.Contains(args[2], "--cacheonly") {
			t.Fatal("unexpected inspection payload")
		}
		return []byte(`{"findings":[{"code":"ssh-root","severity":"high","title":"root login","evidence":"yes","action":"review"}],"checks":[{"name":"SSH","state":"checked"}]}`), nil
	}
	r := d.scan(context.Background(), core.NodeStatus{Host: "node-1", Address: "10.0.0.1", Registered: true})
	if r.Error != "" || len(r.Findings) != 1 || len(a.snapshot()) != 1 {
		t.Fatalf("scan missing result/activity: %+v", r)
	}
	d.record(r)
	d.record(r)
	if len(s.RecentAgentMessages(60)) != 1 {
		t.Fatal("unchanged findings repeated")
	}
	r.Findings = []securityFinding{}
	d.record(r)
	if len(s.RecentAgentMessages(60)) != 2 {
		t.Fatal("resolution not notified")
	}
	reopened, e := openDaybreak(path, s, creds, a)
	if e != nil || len(reopened.disk.History) != 3 {
		t.Fatal("history not persisted", e)
	}
	reopened.disk.Policy = daybreakPolicy{Enabled: true, IntervalHours: 24}
	if len(reopened.targets(false)) != 0 {
		t.Fatal("fresh node was scanned again")
	}
	s.RegisterNode("node-2", "10.0.0.2")
	if len(reopened.targets(false)) != 1 {
		t.Fatal("new node not due")
	}
	d.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		return nil, errors.New("private connection error")
	}
	failed := d.scan(context.Background(), core.NodeStatus{Host: "node-1", Address: "10.0.0.1"})
	if failed.Error == "" || len(failed.Findings) != 0 {
		t.Fatal("SSH failure misrepresented as security success")
	}
}
func TestDaybreakSnapshotIncludesUnscannedPolicyTargets(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("target", "192.0.2.1")
	store.RegisterNode("outside", "192.0.2.2")
	service, err := openDaybreak(filepath.Join(t.TempDir(), "security.json"), store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	service.disk.Policy.Hosts = []string{"target"}
	scope := service.snapshot(false)["scope"].(map[string]string)
	if len(scope) != 1 || scope["target"] != "192.0.2.1" {
		t.Fatalf("unexpected policy scope without results: %v", scope)
	}
}

func TestDaybreakPolicyRequiresAdminAndPersistsDisabled(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "security.json"), s, nil, nil)
	mux := http.NewServeMux()
	d.register(mux)
	request := func(role, body string) int {
		r := httptest.NewRequest("PUT", "/api/daybreak/policy", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	if request("operator", `{"enabled":true,"interval_hours":24}`) != 403 {
		t.Fatal("operator changed policy")
	}
	if request("admin", `{"enabled":false,"interval_hours":0}`) != 400 {
		t.Fatal("invalid interval accepted")
	}
	if request("admin", `{"enabled":false,"interval_hours":12,"hosts":["missing"]}`) != 400 {
		t.Fatal("unregistered target accepted")
	}
	if request("admin", `{"enabled":false,"interval_hours":12,"hosts":[]}`) != 200 {
		t.Fatal("valid policy failed")
	}
	// register starts a scheduler; test reads and fixture edits share its mutex.
	d.mu.Lock()
	unexpected := d.running || d.disk.Policy.Enabled || d.disk.Policy.IntervalHours != 12
	d.mu.Unlock()
	if unexpected {
		t.Fatal("disabled inspection still running")
	}
	d.mu.Lock()
	d.disk.Policy.Enabled = true
	d.disk.Results["removed"] = securityResult{Host: "removed", At: time.Now()}
	d.mu.Unlock()
	if len(d.snapshot(false)["results"].([]securityResult)) != 0 {
		t.Fatal("removed node appears current")
	}
}

func TestSecurityQuestionKeepsExactNodeAndUnknownChecks(t *testing.T) {
	if contextHostMention("선택 노드 node-20의 보안", "node-2") || !contextHostMention("node-20의 보안", "node-20") {
		t.Fatal("node prefix confused")
	}
	d := &daybreakService{disk: daybreakDisk{Policy: daybreakPolicy{Enabled: true}, Results: map[string]securityResult{"node-20": {Host: "node-20", Checks: []securityCheck{{Name: "firewalld 상태", State: "unknown"}}}}}}
	if !strings.Contains(d.evidence("node-20의 보안"), "firewalld 상태") {
		t.Fatal("missing inspection limits in LLM evidence")
	}
	d.disk.Results["node-2"] = securityResult{Host: "node-2", Findings: []securityFinding{{Code: "unrelated", Title: "다른 노드의 위험"}}}
	if strings.Contains(d.evidence("node-20의 보안"), "다른 노드의 위험") {
		t.Fatal("unrelated security findings mixed into selected node")
	}
}
