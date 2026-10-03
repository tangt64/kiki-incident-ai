package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func workflowFixture(t *testing.T) (*runbookService, *http.ServeMux, core.GeneratedTask, string) {
	t.Helper()
	path := t.TempDir() + "/state.json"
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RegisterNode("node-2", "192.0.2.22")
	if err != nil {
		t.Fatal(err)
	}
	remote := func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "is-failed") {
			return []byte("failed\n"), nil
		}
		return []byte("test journal"), nil
	}
	i, err := createLiveDemoFault(context.Background(), store, nil, "node-2", remote)
	if err != nil {
		t.Fatal(err)
	}
	i, err = store.Diagnose(i.ID)
	if err != nil {
		t.Fatal(err)
	}
	s := newRunbookService(store)
	s.engineInvoke = func(context.Context, incidentEnginePlan, string) ([]byte, error) {
		return []byte("fixed procedure output"), nil
	}
	p, err := s.incidentEnginePlan(i, "shell")
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.saveTask(i, p)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.registerGeneratedTasks(mux, "root")
	return s, mux, task, path
}
func workflowRequest(mux *http.ServeMux, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("X-Incident-Token", token)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}
func TestWorkflowAutomaticVerificationAndPersistentDiscussion(t *testing.T) {
	s, mux, task, path := workflowFixture(t)
	reads := 0
	s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "systemctl" {
			reads++
			return []byte("inactive\n"), nil
		}
		return []byte("old failure history"), nil
	}
	body := `{"engineer":"tester","fingerprint":"` + task.Fingerprint + `"}`
	for _, mode := range []string{"approve", "check", "execute"} {
		w := workflowRequest(mux, "/api/tasks/"+task.ID+"/"+mode, "root", body)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", mode, w.Code, w.Body)
		}
	}
	latest, _ := s.findTask(task.ID)
	i, _ := s.store.Get(task.IncidentID)
	if latest.Verification == nil || !latest.Verification.Recovered || i.Status != "resolved" || reads != 2 {
		t.Fatalf("false recovery: %+v %s reads=%d", latest.Verification, i.Status, reads)
	}
	reopened, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reopened.GeneratedTasks()[0]
	if len(persisted.Events) < 4 || len(persisted.Messages) < 4 || persisted.Verification == nil {
		t.Fatalf("missing persisted workflow: %+v", persisted)
	}
}
func TestWorkflowStateDriftAndSSHFailureRemainUnresolved(t *testing.T) {
	for _, kind := range []string{"drift", "ssh", "journal"} {
		t.Run(kind, func(t *testing.T) {
			s, _, task, _ := workflowFixture(t)
			if err := s.store.Approve(task.IncidentID, "tester"); err != nil {
				t.Fatal(err)
			}
			if err := s.store.RecordRunbook(task.IncidentID, core.RunbookRun{At: time.Now().UTC(), Mode: "execute", Runbook: "generated-shell-" + task.Unit, Fingerprint: task.Fingerprint, ExitCode: 0}); err != nil {
				t.Fatal(err)
			}
			count := 0
			s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
				if kind == "journal" && args[0] != "systemctl" {
					return nil, errors.New("journal denied")
				}
				if kind == "ssh" {
					return []byte("active"), errors.New("SSH failed")
				}
				if args[0] == "systemctl" {
					count++
					if kind == "journal" {
						return []byte("inactive"), nil
					}
					if count == 1 {
						return []byte("inactive"), nil
					}
					return []byte("failed"), nil
				}
				return []byte("journal"), nil
			}
			task, _ = s.findTask(task.ID)
			v, _ := s.verifyTask(context.Background(), task)
			i, _ := s.store.Get(task.IncidentID)
			if v.Recovered || i.Status == "resolved" {
				t.Fatalf("false success: %+v", v)
			}
		})
	}
	if recoveredTaskState(core.GeneratedTask{Unit: "nginx.service"}, "inactive") || recoveredTaskState(core.GeneratedTask{Unit: "nginx.service"}, "unknown") {
		t.Fatal("ordinary service treated as recovered")
	}
}
func TestWorkflowRetryFreshEvidenceNewApprovalAndNoDuplicate(t *testing.T) {
	s, mux, task, _ := workflowFixture(t)
	if w := workflowRequest(mux, "/api/tasks/"+task.ID+"/retry", "root", "{}"); w.Code != 409 {
		t.Fatal("unexecuted task retry allowed")
	}
	if err := s.store.RecordRunbook(task.IncidentID, core.RunbookRun{At: time.Now().UTC(), Mode: "execute", Runbook: "generated-shell-" + task.Unit, Fingerprint: task.Fingerprint, ExitCode: 1, Output: "remote execution failed"}); err != nil {
		t.Fatal(err)
	}
	state := "active"
	s.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "systemctl" {
			return []byte(state), nil
		}
		return []byte("service failed"), nil
	}
	path := "/api/tasks/" + task.ID + "/retry"
	if w := workflowRequest(mux, path, "viewer", "{}"); w.Code != 403 {
		t.Fatal("unauthorized retry")
	}
	if w := workflowRequest(mux, path, "root", "{}"); w.Code != 409 {
		t.Fatal("retry without current failed state")
	}
	state = "failed"
	w := workflowRequest(mux, path, "root", "{}")
	if w.Code != 201 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	var next core.GeneratedTask
	if err := json.Unmarshal(w.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	incident, _ := s.store.Get(next.IncidentID)
	latest, _ := s.findTask(next.ID)
	if next.IncidentID == task.IncidentID || incident.ApprovedBy != "" || incident.Status != "analyzed" || len(next.Runs) != 0 || latest.ParentTaskID != task.ID {
		t.Fatalf("retry inherited history or approval: %+v", incident)
	}
	if w := workflowRequest(mux, path, "root", "{}"); w.Code != 200 || len(s.store.GeneratedTasks()) != 2 {
		t.Fatal("duplicate retry generated")
	}
	s.engineInvoke = func(_ context.Context, _ incidentEnginePlan, mode string) ([]byte, error) {
		if mode == "execute" {
			state = "inactive"
		}
		return []byte("retry success"), nil
	}
	body := `{"engineer":"second reviewer","fingerprint":"` + next.Fingerprint + `"}`
	for _, mode := range []string{"approve", "check", "execute"} {
		if w := workflowRequest(mux, "/api/tasks/"+next.ID+"/"+mode, "root", body); w.Code != 200 {
			t.Fatalf("retry %s: %d %s", mode, w.Code, w.Body)
		}
	}
	recovered, _ := s.store.Get(next.IncidentID)
	original, _ := s.store.Get(task.IncidentID)
	if recovered.Status != "resolved" || original.Status != "resolved" {
		t.Fatal("successful replacement left original incident unresolved")
	}
	old, _ := s.findTask(task.ID)
	if len(old.Runs) != 1 || old.Runs[0].ExitCode != 1 {
		t.Fatal("failed history erased")
	}
}
