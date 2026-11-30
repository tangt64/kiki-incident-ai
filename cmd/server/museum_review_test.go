package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
)

func TestMuseumPlanApplyRequiresCurrentApproval(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := openMuseum(filepath.Join(dir, "museum.json"), store, &sshCredentialStore{}, &automationCodeService{})
	if err != nil {
		t.Fatal(err)
	}
	s.enabled = true
	s.invoke = func(context.Context, museumJob, string) (string, int, []museumPlanChange, error) {
		return "apply fixture", 0, nil, nil
	}
	s.image = "sha256:" + strings.Repeat("a", 64)
	a, err := s.importVersion("", "OpenTofu 시험", "", "opentofu", "main.tf", "test", "test", []codegen.ProjectFile{{Path: "main.tf", Content: `resource "terraform_data" "sample" {}`}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.data.Assets[0].Versions[0].Published = true
	tmpl := museumTemplate{ID: "fixture", Name: "fixture", Revision: 1, AssetID: a.ID, AssetVersion: 1, Workspace: "fixture"}
	s.data.Templates = []museumTemplate{tmpl}
	s.data.WorkspaceOwners = map[string]string{"fixture": tmpl.ID}
	snap, err := s.snapshot(s.data, tmpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Repeat("b", 64)
	job := museumJob{ID: museumID(), TemplateID: tmpl.ID, Fingerprint: snap.Fingerprint, Snapshot: snap, Status: "checked", PlanHash: plan, ApprovedBy: "reviewer", UpdatedAt: time.Now().UTC(), ApprovedAt: time.Now().Add(-20 * time.Minute)}
	s.data.Jobs = []museumJob{job}
	registry, err := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, operator, err := registry.createWithPolicy("operator", "operator", nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.register(mux)
	handler := apiAccess("admin", registry, mux)
	mutate := func(action, token, hash string, want int) {
		t.Helper()
		body := map[string]string{"fingerprint": snap.Fingerprint}
		if hash != "" {
			body["plan_sha256"] = hash
		}
		payload, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/museum/jobs/"+job.ID+"/"+action, bytes.NewReader(payload))
		r.Header.Set("X-Incident-Token", token)
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d (%s)", action, w.Code, want, w.Body.String())
		}
	}
	mutate("execute", operator, "", 409)
	mutate("approve-plan", operator, plan, 403)
	mutate("approve-plan", "admin", strings.Repeat("c", 64), 409)
	mutate("approve-plan", "admin", plan, 200)
	if s.data.Jobs[0].ApprovedPlanHash != plan || s.data.Jobs[0].PlanApprovedBy != "root" {
		t.Fatal("정확한 Plan 승인이 기록되지 않았습니다")
	}
	s.data.Jobs[0].PlanHash = strings.Repeat("c", 64)
	mutate("execute", operator, "", 409)
	s.data.Jobs[0].PlanHash = plan
	expired := time.Now().Add(-16 * time.Minute)
	s.data.Jobs[0].PlanApprovedAt = &expired
	mutate("execute", operator, "", 409)
	mutate("approve-plan", "admin", plan, 200)
	mutate("execute", operator, "", 202)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		status := s.data.Jobs[0].Status
		s.mu.Unlock()
		if status == "succeeded" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("작업 종료가 기록되지 않았습니다")
}

func TestMuseumArchiveRetentionKeepsAuditAndState(t *testing.T) {
	dir := t.TempDir()
	s := &museumService{path: filepath.Join(dir, "museum.json"), work: filepath.Join(dir, "work"), busy: make(chan struct{}, 1)}
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	finished := museumJob{ID: museumID(), Status: "succeeded", UpdatedAt: old, ApprovedBy: "actor", PlanApprovedBy: "plan-actor", Output: "raw output"}
	active := museumJob{ID: museumID(), Status: "checked", UpdatedAt: old, Snapshot: museumSnapshot{Asset: museumAsset{Engine: "ansible"}}}
	s.data.Jobs = append([]museumJob{finished, active}, make([]museumJob, museumActiveHistoryLimit-2)...)
	if err := s.rotateJobHistory(&s.data, now); err != nil {
		t.Fatal(err)
	}
	if len(s.data.Jobs) != museumActiveHistoryLimit-1 {
		t.Fatal("완료 기록이 작업 한도에서 제거되지 않았습니다")
	}
	rows, _, err := s.archivedJobs("", 25)
	if err != nil || len(rows) != 1 || rows[0].ID != finished.ID || rows[0].PlanApprovedBy != "plan-actor" {
		t.Fatalf("audit=%+v err=%v", rows, err)
	}
	for _, p := range []string{filepath.Join(s.work, "jobs", finished.ID), filepath.Join(s.work, "jobs", active.ID), filepath.Join(s.work, "states", "fixture")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.pruneJobArtifacts(now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.work, "jobs", finished.ID)); !os.IsNotExist(err) {
		t.Fatal("만료한 산출물이 남았습니다", err)
	}
	for _, p := range []string{filepath.Join(s.work, "jobs", active.ID), filepath.Join(s.work, "states", "fixture")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal("검토 중 산출물 또는 State가 삭제됐습니다", err)
		}
	}
	if rows, _, err := s.archivedJobs("", 25); err != nil || len(rows) != 1 {
		t.Fatal("산출물 정리 후 감사 기록 누락", err)
	}
}
