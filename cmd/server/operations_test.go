package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryBeforeAfterRestartAndRecurrence(t *testing.T) {
	s, _, task, _ := workflowFixture(t)
	path := filepath.Join(t.TempDir(), "operations.json")
	o, e := openOperations(path, s)
	if e != nil {
		t.Fatal(e)
	}
	s.operations = o
	state := "failed"
	requests := 0
	s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "curl" {
			requests++
			return []byte("200"), nil
		}
		return []byte(state), nil
	}
	o.disk.Profiles[task.Host] = fleetProfile{Environment: "poc", Role: "worker", HealthPort: 8081}
	i, _ := s.store.Get(task.IncidentID)
	if e = o.baseline(context.Background(), i); e != nil {
		t.Fatal(e)
	}
	state = "active"
	if e = o.verified(context.Background(), task, core.TaskVerification{Recovered: true}); e != nil {
		t.Fatal(e)
	}
	r := o.disk.Recoveries[i.ID]
	if r.Before.State != "failed" || r.After.State != "active" || r.After.RequestSuccess == nil || !*r.After.RequestSuccess || requests != 2 {
		t.Fatalf("comparison lost: %+v", r)
	}
	restored, e := openOperations(path, s)
	if e != nil {
		t.Fatal(e)
	}
	if restored.disk.Profiles[task.Host].Role != "worker" || restored.disk.Recoveries[i.ID].Observation != "재발 관찰 중" {
		t.Fatal("restart lost pending observation")
	}
	state = "failed"
	r = restored.disk.Recoveries[i.ID]
	r.Due = time.Now().Add(-time.Minute)
	restored.disk.Recoveries[i.ID] = r
	restored.observe(context.Background())
	r = restored.disk.Recoveries[i.ID]
	if r.Observation != "재발 감지" || r.Checks != 1 {
		t.Fatalf("recurrence missing: %+v", r)
	}
	count := len(s.store.ListPreviews())
	restored.observe(context.Background())
	if len(s.store.ListPreviews()) != count {
		t.Fatal("duplicate follow-up")
	}
}
func TestRecoveryObservationThreeChecksAndChangedAddress(t *testing.T) {
	s, _, task, _ := workflowFixture(t)
	o, _ := openOperations(filepath.Join(t.TempDir(), "ops.json"), s)
	s.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return []byte("active"), nil }
	o.verified(context.Background(), task, core.TaskVerification{Recovered: true})
	for j := 0; j < 3; j++ {
		r := o.disk.Recoveries[task.IncidentID]
		r.Due = time.Now().Add(-time.Minute)
		o.disk.Recoveries[task.IncidentID] = r
		o.observe(context.Background())
	}
	if o.disk.Recoveries[task.IncidentID].Observation != "3회 재발 관찰 통과" {
		t.Fatal("stable observation not complete")
	}
	r := o.disk.Recoveries[task.IncidentID]
	r.Observation = "재발 관찰 중"
	r.Address = "192.0.2.99"
	r.Due = time.Now().Add(-time.Minute)
	o.disk.Recoveries[task.IncidentID] = r
	o.observe(context.Background())
	if o.disk.Recoveries[task.IncidentID].Observation != "재발 확인 불가" {
		t.Fatal("changed destination treated as healthy")
	}
}
func TestOperationsPermissionsBoundedResponseAndReconcile(t *testing.T) {
	s, _, task, _ := workflowFixture(t)
	o, _ := openOperations(filepath.Join(t.TempDir(), "ops.json"), s)
	mux := http.NewServeMux()
	o.register(mux)
	req := func(method, path, body, role string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if role != "" {
			r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role, Label: "tester"}))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := req("PUT", "/api/nodes/node-2/profile", `{"role":"worker"}`, "viewer"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("PUT", "/api/nodes/node-2/profile", `{"role":"worker","health_port":65536}`, "admin"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := req("PUT", "/api/nodes/node-2/profile", `{"role":"worker","health_port":8081}`, "admin"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	s.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return []byte("active"), nil }
	w := req("POST", "/api/tasks/"+task.ID+"/reconcile", "{}", "admin")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	latest, _ := s.findTask(task.ID)
	if len(latest.Runs) != 0 || latest.Verification != nil {
		t.Fatal("reconcile fabricated execution success")
	}
	for j := 0; j < 100; j++ {
		id := time.Unix(int64(j), 0).String()
		o.disk.Recoveries[id] = recoveryRecord{IncidentID: id, Before: recoverySample{At: time.Unix(int64(j), 0)}}
	}
	w = req("GET", "/api/operations", "", "")
	var got struct {
		Recoveries []recoveryRecord `json:"recoveries"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || len(got.Recoveries) != 50 {
		t.Fatal("unbounded operations response")
	}
}

func TestHTTPFailurePreventsFalseRecoveryCompletion(t *testing.T) {
	s, mux, task, _ := workflowFixture(t)
	o, _ := openOperations(filepath.Join(t.TempDir(), "ops.json"), s)
	s.operations = o
	o.disk.Profiles[task.Host] = fleetProfile{HealthPort: 8081, HealthPath: "/health"}
	s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "curl" {
			return []byte("503"), nil
		}
		if args[0] == "systemctl" {
			return []byte("inactive"), nil
		}
		return []byte("old journal"), nil
	}
	body := `{"engineer":"tester","fingerprint":"` + task.Fingerprint + `"}`
	for _, mode := range []string{"approve", "check", "execute"} {
		w := workflowRequest(mux, "/api/tasks/"+task.ID+"/"+mode, "root", body)
		if w.Code != 200 {
			t.Fatal(mode, w.Code, w.Body)
		}
	}
	latest, _ := s.findTask(task.ID)
	i, _ := s.store.Get(task.IncidentID)
	if latest.Verification == nil || latest.Verification.Recovered || i.Status == "resolved" {
		t.Fatal("HTTP 503 was incorrectly marked recovered")
	}
	r := o.disk.Recoveries[task.IncidentID]
	if r.Observation != "복구 미확인" || r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatal("command success was not separated from failed HTTP verification")
	}
}
