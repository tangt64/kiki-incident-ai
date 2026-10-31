package main

import (
	"bytes"
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAnalysisFreshChangesWithNewEvidenceAndExecution(t *testing.T) {
	c, id, _ := autonomyFixture(t, "observe")
	v, err := c.store.Diagnose(id)
	if err != nil {
		t.Fatal(err)
	}
	if !analysisFresh(v) {
		t.Fatal("new analysis not fresh")
	}
	preview := summarizeIncident(v)
	if !preview.AnalysisFresh {
		t.Fatal("summary loses fresh state")
	}
	v.Evidence = append(v.Evidence, core.Evidence{})
	if analysisFresh(v) {
		t.Fatal("new evidence ignored")
	}
	v, _ = c.store.Get(id)
	v.RunbookRuns = append(v.RunbookRuns, core.RunbookRun{At: time.Now().UTC()})
	if analysisFresh(v) {
		t.Fatal("execution ignored")
	}
	release, ok := lockDiagnosis(id)
	if !ok {
		t.Fatal("first lock")
	}
	if _, ok := lockDiagnosis(id); ok {
		t.Fatal("duplicate analysis admitted")
	}
	release()
}
func TestInspectionTaskExecutesReadOnlyAndDoesNotResolve(t *testing.T) {
	c, id, count := containerFixture(t, "observe")
	i, _ := c.store.Diagnose(id)
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, _ ...string) ([]byte, error) {
		return []byte("running 0"), nil
	}
	decision := c.runbooks.assessResponse(context.Background(), i)
	c.store.SetResponseDecision(id, decision)
	i, _ = c.store.Get(id)
	p, err := remediationFor(i, c.runbooks)
	if err != nil {
		t.Fatal(err)
	}
	task, err := c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: id, Engine: "ansible", Host: i.Host, Unit: i.Unit, Code: p.Playbook, Fingerprint: playbookFingerprint([]byte(p.Playbook), []byte(id)), Reason: "inspection"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	c.runbooks.registerGeneratedTasks(mux, "root")
	req := httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/inspect", bytes.NewBufferString("{}"))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var run core.RunbookRun
	json.Unmarshal(rec.Body.Bytes(), &run)
	current, _ := c.store.Get(id)
	saved, _ := c.store.GeneratedTask(task.ID)
	if run.Mode != "inspect" || run.ExitCode != 0 || current.Status == "resolved" || *count != 0 || len(saved.Runs) != 1 {
		t.Fatalf("run=%+v status=%s task runs=%d", run, current.Status, len(saved.Runs))
	}
	view := c.runbooks.taskView(saved)
	if view.Status != "completed" || view.Outcome != "inspected" {
		t.Fatalf("view=%+v", view)
	}
	saved.Code += "\nrm -rf /"
	if c.runbooks.inspectionEligible(saved, current) == nil {
		t.Fatal("tampered inspection accepted")
	}
}

func TestCPUReferenceTaskRunsAndBindsAddress(t *testing.T) {
	c, _, count := autonomyFixture(t, "observe")
	c.runbooks.automation = c.automation
	c.automation.value.NonSystemd = true
	i, err := c.store.RecordMonitoringAlert("node", "warning", []core.Evidence{{Time: time.Now(), Source: "prometheus", Message: "cpu_percent: 100"}})
	if err != nil {
		t.Fatal(err)
	}
	task, err := c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: i.ID, Engine: "shell", Host: i.Host, Code: cpuReviewScript, Fingerprint: playbookFingerprint([]byte(cpuReviewScript), []byte("127.0.0.1"))})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.runbooks.inspectionEligible(task, i); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	c.runbooks.registerGeneratedTasks(mux, "root")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/inspect", bytes.NewBufferString("{}")))
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var run core.RunbookRun
	json.Unmarshal(rec.Body.Bytes(), &run)
	if !strings.Contains(run.Output, "Read-only CPU investigation") || run.Mode != "inspect" {
		t.Fatalf("wrong CPU inspection: %+v", run)
	}
	task.Code += "\nexit 1"
	if c.runbooks.inspectionEligible(task, i) == nil {
		t.Fatal("modified CPU script accepted")
	}
	task.Code = cpuReviewScript
	task.Fingerprint = playbookFingerprint([]byte(cpuReviewScript), []byte("192.0.2.1"))
	if c.runbooks.inspectionEligible(task, i) == nil {
		t.Fatal("changed address accepted")
	}
	if *count != 0 {
		t.Fatal("CPU investigation invoked repair")
	}
}
