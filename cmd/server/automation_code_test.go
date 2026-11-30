package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func TestAutomationCodeDraftLifecycleAndAccess(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	llm := &llmSettings{}
	service, err := openAutomationCode(filepath.Join(dir, "drafts.json"), store, llm)
	if err != nil {
		t.Fatal(err)
	}
	service.incident = func(id string) (core.Incident, bool) {
		return core.Incident{ID: id, Host: "test-node", Unit: "demo.service", Status: "analyzed"}, id == "optional-incident"
	}
	calls := 0
	service.generate = func(_ context.Context, engine, prompt, env, incident string) (investigator.AutomationDraft, string, error) {
		calls++
		if prompt == "simulate failure" {
			return investigator.AutomationDraft{}, "", errors.New("fixture unavailable")
		}
		if prompt == "linked" && !strings.Contains(incident, "test-node") {
			t.Error("incident context missing")
		}
		code := map[string]string{"ansible": "- hosts: test\n  tasks:\n    - ansible.builtin.debug:\n        msg: hello\n", "terraform": "resource \"terraform_data\" \"draft\" { input = \"hello\" }", "shell": "#!/bin/sh\nprintf hello\n"}[engine]
		return investigator.AutomationDraft{Code: code, Notes: "별도 검토"}, "fixture-local", nil
	}
	tokens, _ := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	_, viewer, _ := tokens.createWithPolicy("viewer", "viewer", nil)
	_, operator, _ := tokens.createWithPolicy("operator", "operator", nil)
	_, knowledge, _ := tokens.createWithPolicy("knowledge", "knowledge-reader", nil)
	mux := http.NewServeMux()
	service.register(mux)
	handler := apiAccess("test-admin", tokens, mux)
	send := func(method, path, key string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		if key != "" {
			r.Header.Set("X-Incident-Token", key)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		key    string
		status int
	}{{"", 401}, {viewer, 403}, {knowledge, 403}} {
		if w := send("POST", "/api/automation-code", tc.key, map[string]string{"engine": "shell", "prompt": "draft"}); w.Code != tc.status {
			t.Fatalf("access: %d", w.Code)
		}
	}
	for _, engine := range []string{"ansible", "terraform", "shell"} {
		w := send("POST", "/api/automation-code", operator, map[string]string{"engine": engine, "prompt": "draft"})
		if w.Code != 201 {
			t.Fatal(w.Body.String())
		}
		var v automationCodeDraft
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		if v.IncidentID != "" || !v.Report.SyntaxValid || v.CreatedBy == "" {
			t.Fatalf("bad draft: %+v", v)
		}
		get := send("GET", "/api/automation-code/"+v.ID, viewer, nil)
		if get.Code != 200 {
			t.Fatal(get.Body.String())
		}
		path := "/api/automation-code/" + v.ID + "/download?sha256=" + v.Report.SHA256
		file := send("GET", path, viewer, nil)
		if file.Code != 200 || file.Body.String() != v.Code || !strings.HasPrefix(file.Header().Get("Content-Disposition"), "attachment") {
			t.Fatal("download mismatch")
		}
		bundle := send("GET", path+"&format=bundle", viewer, nil)
		zr, e := zip.NewReader(bytes.NewReader(bundle.Body.Bytes()), int64(bundle.Body.Len()))
		if e != nil || len(zr.File) != 4 {
			t.Fatal("bundle missing")
		}
		for _, f := range zr.File {
			if f.Name == "validation.json" {
				r, _ := f.Open()
				b, _ := io.ReadAll(r)
				_ = r.Close()
				if !strings.Contains(string(b), v.Report.SHA256) {
					t.Fatal("bundle report hash mismatch")
				}
			}
		}
		if engine == "shell" {
			if w := send("POST", "/api/automation-code/"+v.ID+"/validate", viewer, map[string]string{"code": v.Code, "sha256": v.Report.SHA256}); w.Code != 403 {
				t.Fatal("viewer edited")
			}
			body := map[string]string{"code": "#!/bin/sh\nif then\n", "sha256": v.Report.SHA256}
			edit := send("POST", "/api/automation-code/"+v.ID+"/validate", operator, body)
			if edit.Code != 200 {
				t.Fatal(edit.Body.String())
			}
			var changed automationCodeDraft
			_ = json.Unmarshal(edit.Body.Bytes(), &changed)
			if changed.Report.SyntaxValid || changed.Revision != 2 {
				t.Fatal("invalid code incorrectly validated")
			}
			if send("GET", path, viewer, nil).Code != 409 || send("POST", "/api/automation-code/"+v.ID+"/validate", operator, body).Code != 409 {
				t.Fatal("stale hash accepted")
			}
		}
	}
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "linked", "incident_id": "missing"}).Code != 404 {
		t.Fatal("missing incident accepted")
	}
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "linked", "incident_id": "optional-incident"}).Code != 201 {
		t.Fatal("optional incident rejected")
	}
	service.busy <- struct{}{}
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "draft"}).Code != 429 {
		t.Fatal("concurrent generation accepted")
	}
	<-service.busy
	before := len(service.drafts)
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "simulate failure"}).Code != 502 || len(service.drafts) != before {
		t.Fatal("failure corrupted drafts")
	}
	loaded, e := openAutomationCode(service.path, store, llm)
	if e != nil || len(loaded.drafts) != before {
		t.Fatal("drafts did not survive reopen")
	}
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "x", "execute": "true"}).Code != 400 {
		t.Fatal("extra execution field accepted")
	}
	if send("POST", "/api/automation-code/unknown/execute", operator, nil).Code != 404 {
		t.Fatal("execution route exists")
	}
	if calls != 5 {
		t.Fatalf("unexpected model calls: %d", calls)
	}

	oldest := service.drafts[0].ID
	for i := 0; i < 51; i++ {
		if w := send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "draft"}); w.Code != 201 {
			t.Fatal(w.Body.String())
		}
	}
	if len(service.drafts) != 50 || send("GET", "/api/automation-code/"+oldest, viewer, nil).Code != 404 {
		t.Fatal("retention is not bounded")
	}
	reloaded, e := openAutomationCode(service.path, store, llm)
	if e != nil || len(reloaded.drafts) != 50 {
		t.Fatal("retention did not survive restart")
	}
	// A failed atomic write must not publish a draft or evict saved history.
	service.path = dir
	latest := service.drafts[len(service.drafts)-1].ID
	if w := send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "prompt": "draft"}); w.Code != 500 {
		t.Fatal("failed persistence reported success")
	}
	if len(service.drafts) != 50 || service.drafts[len(service.drafts)-1].ID != latest {
		t.Fatal("failed persistence mutated state")
	}
}
