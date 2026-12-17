package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"kiki-incident-ai/internal/knowledge"
)

func sweepFixture(t *testing.T) (*conversationCoordinator, core.Incident, core.Incident) {
	t.Helper()
	c, a, b := autoReadyFixture(t)
	c.automation.value = automationConfig{Enabled: true, Mode: "autonomous", PolicyVersion: "test", PolicyApprovedBy: "tester", PolicyApprovedAt: time.Now().UTC()}
	c.llm = &llmSettings{}
	gen, e := openAutomationCode(filepath.Join(t.TempDir(), "drafts.json"), c.store, c.llm)
	if e != nil {
		t.Fatal(e)
	}
	c.sweep = &recoverySweep{ctx: context.Background(), code: gen, cache: map[string]cachedAdvice{}}
	return c, a, b
}
func TestSweepReassessesBeyondFiveAndClosesOnlyProven(t *testing.T) {
	c, a, b := sweepFixture(t)
	for j := 0; j < 7; j++ {
		_, err := c.store.RecordServiceFailure("node", fmt.Sprintf("case%d.service", j), core.Evidence{Time: time.Now().UTC(), Source: "systemd", Message: "service failed"})
		if err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		calls++
		if args[0] != "systemctl" || args[1] != "show" {
			t.Fatal(args)
		}
		if args[2] == a.Unit {
			return []byte("LoadState=loaded\nActiveState=active\nResult=success\nType=simple"), nil
		}
		return []byte("LoadState=loaded\nActiveState=inactive\nType=simple\nResult=success"), nil
	}
	c.sweepPass(context.Background(), c.automation.get(), "all", c.store.Inspections("node", 1))
	s := c.sweep.snapshot()
	if s.Total != 9 || s.Reviewed != 9 || s.Closed != 1 || calls != 10 || s.Rows[a.ID].Stage != "closed" || s.Rows[b.ID].Stage != "hold" {
		t.Fatalf("%+v %d", s, calls)
	}
	got, _ := c.store.Get(a.ID)
	if core.RAGKnowledgeIndex(got) < 0 || len(got.RunbookRuns) != 0 {
		t.Fatal("expected observed recovery only")
	}
}
func TestSweepDuplicateAndUnitSemantics(t *testing.T) {
	c, a, _ := sweepFixture(t)
	a.Unit = "logrotate.service"
	a.Evidence = []core.Evidence{{Message: "Failed with result: duplicate log entry for /var/log/messages"}}
	p, err := remediationFor(a, c.runbooks)
	if err != nil || p.Kind != "inspect-only" || p.RepairPlaybook != "" {
		t.Fatal(p, err)
	}
	next := a
	next.ID = "next"
	if groupKey(next) != groupKey(a) {
		t.Fatal("follow up not grouped")
	}
	next.NodeID = "new"
	if groupKey(next) == groupKey(a) {
		t.Fatal("mixed generations")
	}
	a.Unit = "systemd-coredump@1.service"
	a.Evidence = nil
	if restartBarrier(a) == "" {
		t.Fatal("transient restart")
	}
	task := core.GeneratedTask{Unit: "backup.service"}
	for _, tc := range []struct {
		kind   string
		result string
		want   bool
	}{{"oneshot", "success", true}, {"simple", "success", false}, {"oneshot", "exit-code", false}} {
		read := func(context.Context, core.GeneratedTask, ...string) ([]byte, error) {
			return []byte("Type=" + tc.kind + "\nLoadState=loaded\nActiveState=inactive\nResult=" + tc.result + "\nExecMainStatus=0\nExecMainStartTimestampMonotonic=900"), nil
		}
		if recoveredTaskState(task, checkedUnitState(context.Background(), task, read, "inactive")) != tc.want {
			t.Fatal(tc)
		}
	}
}
func TestSweepAdminAndOverlap(t *testing.T) {
	c, _, _ := sweepFixture(t)
	mux := http.NewServeMux()
	c.registerSweep(mux, "root")
	c.sweep.state.Running = true
	for token, want := range map[string]int{"root": 409, "reader": 403} {
		r := httptest.NewRequest("POST", "/api/autopilot/reassess?mode=all", nil)
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code)
		}
	}
}
func replyLLM(t *testing.T, c *conversationCoordinator, template string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, _ := json.Marshal(map[string]any{"template_id": template, "reason": "중복 설정 대조", "hold": false})
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": string(answer)}, "finish_reason": "stop"}}})
	}))
	c.llm.value = llmConfig{URL: srv.URL + "/v1/chat/completions", Model: "local"}
	return srv
}
func TestSweepDraftRetryAndCache(t *testing.T) {
	c, _, i := sweepFixture(t)
	srv := replyLLM(t, c, "")
	defer srv.Close()
	attempts := 0
	c.sweep.code.generate = func(context.Context, string, string, string, string) (investigator.AutomationDraft, string, error) {
		attempts++
		code := "invalid"
		if attempts > 1 {
			code = "- hosts: all\n  tasks:\n    - ansible.builtin.debug: {msg: review}\n"
		}
		return investigator.AutomationDraft{Code: code}, "local", nil
	}
	for n := 0; n < 2; n++ {
		v := recoveryReview{ID: i.ID, Reason: "configuration error"}
		c.sweep.advise(context.Background(), c, i, &v, false)
		if v.Draft == "" {
			t.Fatal(v)
		}
	}
	if attempts != 2 || len(c.sweep.code.drafts) != 1 || len(c.store.GeneratedTasks()) != 0 {
		t.Fatal("unexpected automatic execution or repeated generation")
	}
}
func TestSweepMuseumBinding(t *testing.T) {
	c, _, i := sweepFixture(t)
	m, err := openMuseum(filepath.Join(t.TempDir(), "museum.json"), c.store, &sshCredentialStore{items: map[string]sshCredential{"node": {User: "tester", Password: "fixture"}}}, c.sweep.code)
	if err != nil {
		t.Fatal(err)
	}
	m.image = "sha256:" + strings.Repeat("a", 64)
	a, err := m.importVersion("", "검증용", "test", "ansible", "main.yml", "upload", "test", []codegen.ProjectFile{{Path: "main.yml", Content: "- hosts: all\n  tasks:\n    - ansible.builtin.debug: {msg: ready}\n"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.data.Assets[0].Versions[0].Published = true
	m.data.Inventories = []museumInventory{{ID: "inv", Name: "local", NodeIDs: []string{c.store.Nodes()[0].NodeID}}}
	m.data.Templates = []museumTemplate{{ID: "verified", Name: "검토", AssetID: a.ID, AssetVersion: 1, InventoryID: "inv", RecoveryUnit: i.Unit}}
	c.sweep.museum = m
	srv := replyLLM(t, c, "verified")
	defer srv.Close()
	for j := 0; j < 2; j++ {
		v := recoveryReview{Reason: "configuration error"}
		c.sweep.advise(context.Background(), c, i, &v, true)
		if v.Job == "" {
			t.Fatal(v)
		}
	}
	if len(m.data.Jobs) != 1 || m.data.Jobs[0].Status != "pending_approval" {
		t.Fatal("approval bypass or duplicate job")
	}
	m.automation = c.automation
	m.enabled = true
	m.runbooks = c.runbooks
	m.ctx = context.Background()
	changed := false
	m.invoke = func(_ context.Context, _ museumJob, mode string) (string, int, []museumPlanChange, error) {
		if mode == "execute" {
			changed = true
		}
		return "fixture", 0, nil, nil
	}
	m.observeRemote = func(_ context.Context, _ museumTarget, _ sshCredential, _ string, args ...string) ([]byte, error) {
		state, inv := "failed", strings.Repeat("1", 32)
		if changed {
			state = "active"
			inv = strings.Repeat("2", 32)
		}
		if strings.Contains(strings.Join(args, " "), "InvocationID") {
			return []byte("Id=" + i.Unit + "\nLoadState=loaded\nActiveState=" + state + "\nInvocationID=" + inv), nil
		}
		return []byte(state), nil
	}
	mux := http.NewServeMux()
	m.registerJobs(mux)
	job := m.data.Jobs[0]
	body, _ := json.Marshal(map[string]any{"fingerprint": job.Fingerprint, "auto_continue": true})
	req := httptest.NewRequest("POST", "/api/museum/jobs/"+job.ID+"/approve", strings.NewReader(string(body)))
	req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "admin", ID: "test-admin"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if m.advanceAlternative(context.Background(), i, core.ResponseDecision{Need: "unnecessary", ServiceState: "active", Source: "ssh-systemd"}, &recoveryReview{}) {
		t.Fatal("healthy target must use passive revalidation")
	}
	for _, want := range []string{"checked", "succeeded", "resolved"} {
		v := recoveryReview{}
		m.advanceAlternative(context.Background(), i, core.ResponseDecision{ServiceState: "failed", Source: "ssh-systemd"}, &v)
		if want == "resolved" {
			latest, _ := c.store.Get(i.ID)
			if latest.Status != "resolved" || core.RAGKnowledgeIndex(latest) < 0 {
				t.Fatal(v, latest.Status)
			}
			break
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			m.mu.Lock()
			status := m.data.Jobs[0].Status
			m.mu.Unlock()
			if status == want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(want, status, v)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

}
func TestSweepLiveLocalLLM(t *testing.T) {
	if os.Getenv("KIKI_SWEEP_LIVE") != "1" {
		t.Skip("local inference opt in")
	}
	c, _, i := sweepFixture(t)
	c.llm.value = llmConfig{URL: "http://127.0.0.1:8080/v1/chat/completions", Model: "kiki-ops"}
	i, err := c.store.RecordServiceFailure("node", "logrotate.service", core.Evidence{Time: time.Now().UTC(), Source: "systemd", Message: "logrotate failed: duplicate log entry for /var/log/test.log, two definitions"})
	if err != nil {
		t.Fatal(err)
	}
	v := recoveryReview{Reason: "중복 설정을 점검하고 백업 후 원복 가능한 대안 제시"}
	ctx, cancel := context.WithTimeout(context.Background(), 130*time.Second)
	defer cancel()
	c.sweep.advise(ctx, c, i, &v, false)
	t.Log("draft", v.Draft != "", "result", v.Reason)
	if v.Draft == "" || len(c.sweep.code.drafts) != 1 || !c.sweep.code.drafts[0].Report.SyntaxValid {
		t.Fail()
	}
}
func TestSweepLocalVector(t *testing.T) {
	if os.Getenv("KIKI_SWEEP_VECTOR") != "1" {
		t.Skip("isolated Qdrant only")
	}
	c, _, i := sweepFixture(t)
	embedding := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input []string `json:"input"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		rows := []any{}
		for idx := range body.Input {
			rows = append(rows, map[string]any{"index": idx, "embedding": []float64{1, 0, 0}})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": rows})
	}))
	defer embedding.Close()
	t.Setenv("INCIDENT_EMBEDDING_URL", embedding.URL)
	docs := []core.Incident{{ID: "verified", Title: "policy", Unit: i.Unit, Host: i.Host, Status: "resolved", Feedback: []core.Feedback{{At: time.Now().UTC(), Verified: true, Resolution: "verified recovery"}}}}
	svc, err := knowledge.New(knowledge.Config{QdrantURL: "http://127.0.0.1:16437", EmbeddingURL: embedding.URL, Dimensions: 3, Model: "test", Collection: fmt.Sprintf("test_%d", time.Now().UnixNano()), Namespace: "local"}, func() []knowledge.Document { return knowledge.Documents(docs) })
	if err != nil {
		t.Fatal(err)
	}
	c.sweep.vector = svc
	if _, err = svc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	ids, refs := c.sweep.references(context.Background(), c, i, "configuration error")
	if len(ids) != 1 || !strings.Contains(refs[0], "verified recovery") {
		t.Fatal(ids, refs)
	}
}

func TestSweepApprovedServiceLifecycle(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	c.sweep = &recoverySweep{ctx: context.Background()}
	checks := []core.NodeInspection{{Host: "node", Status: "critical", At: time.Now().UTC()}}
	c.sweepPass(context.Background(), c.automation.get(), "all", checks)
	i, p := c.repairCandidate(checks)
	if i.ID != id {
		t.Fatal("missing eligible candidate")
	}
	if err := c.audit(i, p, checks); err != nil {
		t.Fatal(err)
	}
	c.executeCandidate(context.Background(), "round-sweep", checks, i, p, "local")
	live, _ := c.store.Get(id)
	if *count != 1 || live.Status != "resolved" || core.RAGKnowledgeIndex(live) < 0 {
		t.Fatal(*count, live.Status)
	}
	c.sweepPass(context.Background(), c.automation.get(), "all", checks)
	if c.sweep.snapshot().Total != 0 {
		t.Fatal("resolved work queued again")
	}
	stages := map[string]bool{}
	for _, e := range c.crew.entries {
		if e.Incident == id {
			stages[e.Role+"/"+e.Next] = true
		}
	}
	for _, link := range []string{"observer/investigator", "auditor/executor", "executor/verifier", "verifier/curator", "curator/"} {
		if !stages[link] {
			t.Fatal(link, stages)
		}
	}
}

func TestSweepPerIncidentProofInSameGroup(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	a, _ := c.store.Get(id)
	a.NodeID = ""
	b, blocked := a, a
	b.ID = "second"
	blocked.ID = "blocked"
	blocked.Evidence = append([]core.Evidence{{Message: "configuration error"}}, a.Evidence...)
	blocked.LastSeen = time.Now().UTC()
	path := filepath.Join(t.TempDir(), "group.json")
	data, err := json.Marshal(map[string]any{"incidents": []core.Incident{blocked, a, b}})
	if err != nil || os.WriteFile(path, data, 0600) != nil {
		t.Fatal("fixture")
	}
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node", "127.0.0.1")
	c.store = store
	c.runbooks.store = store
	c.sweep = &recoverySweep{ctx: context.Background()}
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] != "systemctl" || args[1] != "show" {
			t.Fatal(args)
		}
		return []byte("LoadState=loaded\nActiveState=active\nResult=success\nType=simple"), nil
	}
	c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", Status: "healthy", At: time.Now().UTC()}})
	s := c.sweep.snapshot()
	if s.Closed != 2 || s.Rows[blocked.ID].Stage != "review" || s.Rows[b.ID].Owner != blocked.ID || *count != 0 {
		t.Fatalf("%+v", s)
	}
}
