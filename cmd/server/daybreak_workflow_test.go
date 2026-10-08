package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDaybreakFindingLifecycle(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	path := filepath.Join(t.TempDir(), "security.json")
	d, _ := openDaybreak(path, store, nil, nil)
	now := time.Now().UTC()
	r := securityResult{Host: "node-1", Address: "192.0.2.1", At: now, Findings: []securityFinding{{Code: "ssh-root", Title: "root login"}}, Checks: []securityCheck{{Name: "SSH 유효 설정", State: "checked"}}}
	d.record(r)
	key := "node-1|ssh-root"
	v := d.disk.Workflow[key]
	if v.Status != "unaddressed" {
		t.Fatal(v)
	}
	v.Status = "recheck"
	v.UpdatedAt = now.Add(time.Second)
	d.disk.Workflow[key] = v
	r.Findings = nil
	r.At = now.Add(2 * time.Second)
	r.Checks[0].State = "unknown"
	d.record(r)
	if d.disk.Workflow[key].Status != "recheck" {
		t.Fatal("unknown scan resolved finding")
	}
	r.Checks[0].State = "checked"
	r.Checks = append(r.Checks, securityCheck{Name: "保安更新", State: "unknown"})
	d.record(r)
	if d.disk.Workflow[key].Status != "resolved" {
		t.Fatal("relevant successful check did not resolve")
	}
	r.Findings = []securityFinding{{Code: "ssh-root", Title: "root login"}}
	d.record(r)
	if d.disk.Workflow[key].Status != "unaddressed" {
		t.Fatal("reappearance did not reopen")
	}
	d2, e := openDaybreak(path, store, nil, nil)
	if e != nil || d2.disk.Workflow[key].Status != "unaddressed" {
		t.Fatal("workflow not persisted")
	}
}
func TestDaybreakExceptionsAndPermissions(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "security.json"), store, nil, nil)
	d.disk.Workflow = map[string]securityWorkflow{"n|ssh-root": {Host: "n", Code: "ssh-root", Address: "192.0.2.1", Status: "unaddressed"}}
	mux := http.NewServeMux()
	d.registerWorkflow(mux)
	req := func(body, role string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", "/api/daybreak/workflow", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role, Label: "admin-test"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	body := `{"host":"n","code":"ssh-root","status":"reviewing"}`
	if req(body, "viewer").Code != 403 || req(body, "admin").Code != 200 {
		t.Fatal("permission gate")
	}
	if req(`{"host":"n","code":"ssh-root","status":"resolved"}`, "admin").Code != 400 {
		t.Fatal("unverified resolution accepted")
	}
	if req(`{"host":"n","code":"ssh-root","status":"exception"}`, "admin").Code != 400 {
		t.Fatal("unbounded exception")
	}
	expiry := time.Now().Add(time.Hour)
	body = `{"host":"n","code":"ssh-root","status":"exception","reason":"maintenance","expires_at":"` + expiry.UTC().Format(time.RFC3339) + `"}`
	if req(body, "admin").Code != 200 {
		t.Fatal("valid exception rejected")
	}
	v := d.disk.Workflow["n|ssh-root"]
	if v.Actor != "admin-test" {
		t.Fatal("actor missing")
	}
	d.reconcileFindingsLocked(securityResult{Host: "n", Address: v.Address, At: expiry.Add(time.Second), Findings: []securityFinding{{Code: v.Code}}})
	if d.disk.Workflow["n|ssh-root"].Status != "unaddressed" {
		t.Fatal("expired exception still active")
	}
}
