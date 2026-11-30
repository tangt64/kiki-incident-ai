package main

import (
	"archive/zip"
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

func TestMuseumInventoryAssetsTemplatesAndJobs(t *testing.T) {
	dir := t.TempDir()
	store, e := core.Open(filepath.Join(dir, "nodes.json"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = store.RegisterNode("local-one", "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	nodes := store.Nodes()
	id := nodes[0].NodeID
	before, _ := os.ReadFile(filepath.Join(dir, "nodes.json"))
	creds := &sshCredentialStore{items: map[string]sshCredential{"local-one": {User: "tester", Password: "museum-password-test", SudoPassword: "museum-sudo-test"}}}
	drafts := &automationCodeService{drafts: []automationCodeDraft{{ID: "draft-one", Engine: "shell", Code: "#!/bin/sh\nprintf draft\n"}}}
	s, e := openMuseum(filepath.Join(dir, "museum.json"), store, creds, drafts)
	if e != nil {
		t.Fatal(e)
	}
	s.nodes = func() []core.NodeStatus { return nodes }
	s.enabled = true
	s.image = "sha256:" + strings.Repeat("a", 64)
	s.invoke = func(ctx context.Context, j museumJob, mode string) (string, int, []museumPlanChange, error) {
		return "native " + mode + " museum-password-test museum-sudo-test", 0, nil, nil
	}
	registry, _ := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	_, operator, _ := registry.createWithPolicy("op", "operator", nil)
	_, viewer, _ := registry.createWithPolicy("view", "viewer", nil)
	mux := http.NewServeMux()
	s.register(mux)
	handler := apiAccess("admin", registry, mux)
	send := func(method, url, key string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, url, bytes.NewReader(b))
		r.Header.Set("X-Incident-Token", key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	decode := func(w *httptest.ResponseRecorder, out any) {
		t.Helper()
		if w.Code >= 400 {
			t.Fatal(w.Code, w.Body.String())
		}
		if json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatal("invalid response")
		}
	}
	invBody := map[string]any{"name": "local inventory", "node_ids": []string{id}, "groups": []museumGroup{{Name: "web", NodeIDs: []string{id}, Vars: map[string]any{"port": 8080}}}, "vars": map[string]any{"environment": "test"}}
	if send("POST", "/api/museum/inventories", operator, invBody).Code != 403 {
		t.Fatal("operator changed inventory")
	}
	if send("POST", "/api/museum/assets", viewer, map[string]any{}).Code != 403 {
		t.Fatal("viewer created asset")
	}
	if send("GET", "/api/museum", "", nil).Code != 401 {
		t.Fatal("anonymous access")
	}
	var inv museumInventory
	decode(send("POST", "/api/museum/inventories", "admin", invBody), &inv)
	exported := send("GET", "/api/museum/inventories/"+inv.ID+"/export", viewer, nil)
	if exported.Code != 200 || strings.Contains(exported.Body.String(), "museum-password-test") || strings.Contains(exported.Body.String(), "museum-sudo-test") {
		t.Fatal("inventory disclosed credentials")
	}
	if e := museumVars(map[string]any{"x": map[string]any{"ansible_host": "other"}}); e == nil {
		t.Fatal("nested connection override accepted")
	}
	if e := museumVars(map[string]any{"api_key": "secret"}); e == nil {
		t.Fatal("secret variable accepted")
	}
	bad := inv
	bad.Groups = append(bad.Groups, museumGroup{Name: "other", NodeIDs: []string{id}, Vars: map[string]any{"port": 9090}})
	if _, _, e = s.resolveInventory(bad); e == nil {
		t.Fatal("group conflict hidden")
	}
	var asset museumAsset
	files := []codegen.ProjectFile{{Path: "legacy.yml", Content: "- hosts: web\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug: {msg: ready}\n"}}
	decode(send("POST", "/api/museum/assets", operator, map[string]any{"name": "legacy", "engine": "ansible", "entry": "legacy.yml", "files": files}), &asset)
	v := asset.Versions[0]
	if v.Report.Status == "invalid" {
		t.Fatal(v.Report)
	}
	if send("POST", "/api/museum/assets/"+asset.ID+"/publish", operator, map[string]any{"version": 1, "sha256": v.SHA256}).Code != 403 {
		t.Fatal("operator published")
	}
	decode(send("POST", "/api/museum/assets/"+asset.ID+"/publish", "admin", map[string]any{"version": 1, "sha256": v.SHA256}), &map[string]any{})
	var template museumTemplate
	decode(send("POST", "/api/museum/templates", operator, map[string]any{"name": "legacy run", "asset_id": asset.ID, "asset_version": 1, "inventory_id": inv.ID, "vars": map[string]any{}, "workspace": "local_test"}), &template)
	var snapshot museumSnapshot
	decode(send("GET", "/api/museum/templates/"+template.ID+"/preview", operator, nil), &snapshot)
	if len(snapshot.Targets) != 1 || snapshot.Version.Number != 1 {
		t.Fatal("incorrect template resolution")
	}
	var job museumJob
	decode(send("POST", "/api/museum/templates/"+template.ID+"/jobs", operator, map[string]string{"fingerprint": snapshot.Fingerprint}), &job)
	if send("POST", "/api/museum/jobs/"+job.ID+"/check", operator, map[string]string{"fingerprint": job.Fingerprint}).Code != 409 {
		t.Fatal("unapproved check executed")
	}
	if send("POST", "/api/museum/jobs/"+job.ID+"/approve", operator, map[string]string{"fingerprint": job.Fingerprint}).Code != 403 {
		t.Fatal("operator approved")
	}
	decode(send("POST", "/api/museum/jobs/"+job.ID+"/approve", "admin", map[string]string{"fingerprint": job.Fingerprint}), &map[string]any{})
	poll := func(status string) {
		t.Helper()
		for i := 0; i < 100; i++ {
			s.mu.Lock()
			j := museumFindJob(&s.data, job.ID)
			actual := j.Status
			out := j.Output
			s.mu.Unlock()
			if actual == status {
				if strings.Contains(out, "museum-password-test") || strings.Contains(out, "museum-sudo-test") {
					t.Fatal("secret output not redacted")
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("job did not reach ", status)
	}
	if w := send("POST", "/api/museum/jobs/"+job.ID+"/check", operator, map[string]string{"fingerprint": job.Fingerprint}); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	poll("checked")
	if w := send("POST", "/api/museum/jobs/"+job.ID+"/execute", operator, map[string]string{"fingerprint": job.Fingerprint}); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	poll("succeeded")
	if send("POST", "/api/museum/jobs/"+job.ID+"/execute", operator, map[string]string{"fingerprint": job.Fingerprint}).Code != 409 {
		t.Fatal("job executed twice")
	}
	viewed := send("GET", "/api/museum/jobs/"+job.ID, viewer, nil)
	if strings.Contains(viewed.Body.String(), "native execute") {
		t.Fatal("viewer saw execution log")
	}
	files[0].Content += "\n# new version\n"
	var updated museumAsset
	decode(send("PUT", "/api/museum/assets/"+asset.ID, operator, map[string]any{"name": "legacy", "engine": "ansible", "entry": "legacy.yml", "files": files, "expected_version": 1}), &updated)
	if updated.Versions[0].SHA256 != v.SHA256 || len(updated.Versions) != 2 {
		t.Fatal("published version mutated")
	}
	var still museumSnapshot
	decode(send("GET", "/api/museum/templates/"+template.ID+"/preview", operator, nil), &still)
	if still.Fingerprint != snapshot.Fingerprint {
		t.Fatal("new version silently changed pinned template")
	}
	var next museumJob
	decode(send("POST", "/api/museum/templates/"+template.ID+"/jobs", operator, map[string]string{"fingerprint": still.Fingerprint}), &next)
	nodes[0].Address = "127.0.0.2"
	if send("POST", "/api/museum/jobs/"+next.ID+"/approve", "admin", map[string]string{"fingerprint": next.Fingerprint}).Code != 409 {
		t.Fatal("changed node retained approval")
	}
	nodes[0].Address = "127.0.0.1"
	creds.items["local-one"] = sshCredential{User: "tester", Password: "rotated"}
	if send("POST", "/api/museum/jobs/"+next.ID+"/approve", "admin", map[string]string{"fingerprint": next.Fingerprint}).Code != 409 {
		t.Fatal("changed SSH credential retained approval")
	}
	nodes[0].Registered = false
	if send("GET", "/api/museum/inventories/"+inv.ID+"/preview", viewer, nil).Code != 409 {
		t.Fatal("removed node resurrected")
	}
	nodes[0].Registered = true
	var imported museumAsset
	decode(send("POST", "/api/museum/assets", operator, map[string]any{"name": "generated", "draft_id": "draft-one"}), &imported)
	drafts.drafts[0].Code = "changed"
	if imported.Versions[0].Files[0].Content == "changed" {
		t.Fatal("import aliases mutable draft")
	}
	zipResponse := send("GET", "/api/museum/assets/"+asset.ID+"/download?version=1", viewer, nil)
	unpacked, e := museumZip(zipResponse.Body.Bytes())
	if e != nil || len(unpacked) != 1 || unpacked[0].Content == files[0].Content {
		t.Fatal("old asset ZIP changed")
	}
	if send("DELETE", "/api/museum/jobs/"+job.ID, viewer, nil).Code != 403 {
		t.Fatal("viewer pruned history")
	}
	decode(send("DELETE", "/api/museum/jobs/"+job.ID, "admin", nil), &map[string]any{})
	reloaded, e := openMuseum(s.path, store, creds, drafts)
	if e != nil || len(reloaded.data.Assets) != 2 || len(reloaded.data.Templates) != 1 {
		t.Fatal("museum did not survive restart")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "nodes.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("museum altered existing nodes")
	}
	if strings.Contains(send("GET", "/api/museum", viewer, nil).Body.String(), s.data.Seal) {
		t.Fatal("approval key exposed")
	}
}
func TestMuseumZipRejectsUnsafeEntries(t *testing.T) {
	for _, name := range []string{"../escape.yml", "/absolute.yml", "a/../b.yml"} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		f, _ := z.Create(name)
		_, _ = f.Write([]byte("text"))
		_ = z.Close()
		if _, e := museumZip(b.Bytes()); e == nil {
			t.Fatal("unsafe archive accepted")
		}
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(os.ModeSymlink | 0777)
	f, _ := z.CreateHeader(h)
	_, _ = f.Write([]byte("/etc/passwd"))
	_ = z.Close()
	if _, e := museumZip(b.Bytes()); e == nil {
		t.Fatal("symlink accepted")
	}
}
