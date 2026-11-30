package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func TestAutomationProjectAPIAndArchive(t *testing.T) {
	dir := t.TempDir()
	store, _ := core.Open(filepath.Join(dir, "incidents.json"))
	service, err := openAutomationCode(filepath.Join(dir, "drafts.json"), store, &llmSettings{})
	if err != nil {
		t.Fatal(err)
	}
	service.generateProject = func(_ context.Context, engine, prompt, env, incident string) (investigator.AutomationProjectDraft, string, error) {
		files := []codegen.ProjectFile{{Path: "site.yml", Content: "- hosts: test\n  roles: [web]\n"}, {Path: "roles/web/tasks/main.yml", Content: "- ansible.builtin.debug: {msg: draft}\n"}}
		if engine == "terraform" {
			files = []codegen.ProjectFile{{Path: "main.tf", Content: "module \"sample\" { source = \"./modules/sample\" }\n"}, {Path: "modules/sample/main.tf", Content: "resource \"terraform_data\" \"sample\" { input = \"draft\" }\n"}}
		}
		if prompt == "unsafe" {
			files[1].Path = "../outside"
		}
		return investigator.AutomationProjectDraft{Files: files, Notes: "검토용 프로젝트"}, "fixture-local", nil
	}
	tokens, _ := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	_, viewer, _ := tokens.createWithPolicy("viewer", "viewer", nil)
	_, operator, _ := tokens.createWithPolicy("operator", "operator", nil)
	mux := http.NewServeMux()
	service.register(mux)
	handler := apiAccess("admin", tokens, mux)
	send := func(method, url, key string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, url, bytes.NewReader(b))
		r.Header.Set("X-Incident-Token", key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, engine := range []string{"ansible", "terraform"} {
		w := send("POST", "/api/automation-code", operator, map[string]string{"engine": engine, "mode": "project", "prompt": "create project"})
		if w.Code != 201 {
			t.Fatal(w.Body.String())
		}
		var v automationCodeDraft
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		if v.Mode != "project" || len(v.Files) != 2 || v.Code != "" || v.Report.Status != "review_required" {
			t.Fatalf("invalid project %+v", v)
		}
		url := "/api/automation-code/" + v.ID + "/download?sha256=" + v.Report.SHA256
		zipResponse := send("GET", url+"&format=bundle", viewer, nil)
		if zipResponse.Code != 200 {
			t.Fatal(zipResponse.Body.String())
		}
		zr, e := zip.NewReader(bytes.NewReader(zipResponse.Body.Bytes()), int64(zipResponse.Body.Len()))
		if e != nil || len(zr.File) != 5 {
			t.Fatal("project ZIP entries missing")
		}
		found := map[string][]byte{}
		for _, f := range zr.File {
			r, _ := f.Open()
			found[f.Name], _ = io.ReadAll(r)
			_ = r.Close()
		}
		for _, f := range v.Files {
			if string(found[f.Path]) != f.Content {
				t.Fatal("archive modified file content")
			}
		}
		if !strings.Contains(string(found["kiki-manifest.json"]), v.Report.SHA256) {
			t.Fatal("manifest hash mismatch")
		}
		file := send("GET", url+"&file="+v.Files[0].Path, viewer, nil)
		if file.Code != 200 || file.Body.String() != v.Files[0].Content {
			t.Fatal("selected file mismatch")
		}
		if send("GET", url+"&file=../outside", viewer, nil).Code != 404 {
			t.Fatal("download path escape accepted")
		}
		edit := append([]codegen.ProjectFile{}, v.Files...)
		edit[0].Content = strings.ReplaceAll(edit[0].Content, "web", "missing")
		if engine == "terraform" {
			edit[0].Content = "module \"sample\" { source = \"./modules/missing\" }\n"
		}
		body := map[string]any{"files": edit, "sha256": v.Report.SHA256}
		if send("POST", "/api/automation-code/"+v.ID+"/validate", viewer, body).Code != 403 {
			t.Fatal("viewer edited project")
		}
		changed := send("POST", "/api/automation-code/"+v.ID+"/validate", operator, body)
		if changed.Code != 200 {
			t.Fatal(changed.Body.String())
		}
		var current automationCodeDraft
		_ = json.Unmarshal(changed.Body.Bytes(), &current)
		if current.Report.Status != "invalid" || current.Revision != 2 {
			t.Fatal("reference failure hidden")
		}
		if send("GET", url+"&format=bundle", viewer, nil).Code != 409 {
			t.Fatal("stale ZIP allowed")
		}
		unsafe := append([]codegen.ProjectFile{}, edit...)
		unsafe[1].Path = "../outside"
		if send("POST", "/api/automation-code/"+v.ID+"/validate", operator, map[string]any{"files": unsafe, "sha256": current.Report.SHA256}).Code != 400 {
			t.Fatal("unsafe edit accepted")
		}
	}
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "shell", "mode": "project", "prompt": "draft"}).Code != 400 {
		t.Fatal("unsupported project accepted")
	}
	before := len(service.drafts)
	if send("POST", "/api/automation-code", operator, map[string]string{"engine": "ansible", "mode": "project", "prompt": "unsafe"}).Code != 502 || len(service.drafts) != before {
		t.Fatal("unsafe model project persisted")
	}
	loaded, e := openAutomationCode(service.path, store, &llmSettings{})
	if e != nil || len(loaded.drafts) != 2 || loaded.drafts[0].Mode != "project" {
		t.Fatal("project persistence failed")
	}
	list := send("GET", "/api/automation-code", viewer, nil)
	if strings.Contains(list.Body.String(), `"content"`) {
		t.Fatal("list includes full project contents")
	}
}
