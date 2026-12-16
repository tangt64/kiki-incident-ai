package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestGeneratedTaskPersistenceApprovalAndExecution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node-2", "192.0.2.22"); err != nil {
		t.Fatal(err)
	}
	remote := func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "is-failed") {
			return []byte("failed\n"), nil
		}
		return nil, nil
	}
	incident, err := createLiveDemoFault(context.Background(), store, nil, "node-2", remote)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Diagnose(incident.ID); err != nil {
		t.Fatal(err)
	}
	s := newRunbookService(store)
	s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "systemctl" {
			return []byte("inactive\n"), nil
		}
		return []byte("training journal"), nil
	}
	executions := 0
	s.engineInvoke = func(_ context.Context, _ incidentEnginePlan, mode string) ([]byte, error) {
		if mode == "execute" {
			executions++
		}
		return []byte("verified test output"), nil
	}
	mux := http.NewServeMux()
	s.registerGeneratedTasks(mux, "root")
	request := func(path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	created := request("/api/incidents/"+incident.ID+"/tasks", "root", `{"engine":"shell"}`)
	if created.Code != 201 {
		t.Fatalf("create: %d %s", created.Code, created.Body)
	}
	var task core.GeneratedTask
	if err := json.Unmarshal(created.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	if task.ID == "" || task.Code == "" || !task.Executable {
		t.Fatalf("missing artifact: %+v", task)
	}
	request("/api/incidents/"+incident.ID+"/tasks", "root", `{"engine":"shell"}`)
	if len(store.GeneratedTasks()) != 1 {
		t.Fatal("duplicate artifact persisted")
	}
	history := httptest.NewRecorder()
	mux.ServeHTTP(history, httptest.NewRequest("GET", "/api/incidents/"+incident.ID+"/tasks", nil))
	var refs []core.IncidentTaskRef
	if history.Code != 200 || json.Unmarshal(history.Body.Bytes(), &refs) != nil || len(refs) != 1 || refs[0].ID != task.ID || strings.Contains(history.Body.String(), `"code"`) {
		t.Fatal(history.Body.String())
	}
	body := `{"engineer":"operator","fingerprint":"` + task.Fingerprint + `"}`
	base := "/api/tasks/" + task.ID
	if w := request(base+"/execute", "other", body); w.Code != 403 {
		t.Fatal("non-admin executed task")
	}
	if w := request(base+"/execute", "root", body); w.Code != 409 {
		t.Fatal("unapproved task executed")
	}
	if w := request(base+"/approve", "root", body); w.Code != 200 {
		t.Fatalf("approve: %s", w.Body)
	}
	if w := request(base+"/execute", "root", body); w.Code != 409 {
		t.Fatal("task executed without check")
	}
	if w := request(base+"/check", "root", `{"fingerprint":"changed"}`); w.Code != 409 {
		t.Fatal("changed artifact checked")
	}
	if w := request(base+"/check", "root", body); w.Code != 200 {
		t.Fatalf("check: %s", w.Body)
	}
	if w := request(base+"/execute", "root", body); w.Code != 200 {
		t.Fatalf("execute: %s", w.Body)
	}
	if w := request(base+"/execute", "root", body); w.Code != 409 {
		t.Fatal("task executed twice")
	}
	if executions != 1 {
		t.Fatalf("executions=%d", executions)
	}
	reopened, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	view := (&runbookService{store: reopened}).taskView(reopened.GeneratedTasks()[0])
	if view.Status != "completed" || len(view.Runs) != 2 || view.ApprovedBy != "operator" {
		t.Fatalf("persistent execution state: %+v", view)
	}
}
