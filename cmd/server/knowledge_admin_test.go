package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRAGAdminAuthorizationRevisionAndSanitization(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	body, _ := json.Marshal(map[string]any{"incidents": []core.Incident{{ID: "kb", Title: "title", Host: "node", Status: "resolved", Feedback: []core.Feedback{{Verified: true, Resolution: "original password=NEVER-EXPOSE"}}}}})
	if e := os.WriteFile(path, body, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	tokens, _ := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	mux := http.NewServeMux()
	registerKnowledgeAdmin(mux, s, nil)
	h := apiAccess("root-test", tokens, mux)
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	base := "/api/v1/knowledge/admin/documents"
	for _, role := range []string{"viewer", "operator", "knowledge-reader"} {
		_, key, _ := tokens.createWithPolicy(role, role, nil)
		for _, route := range []struct{ method, path, body string }{{"GET", base, ""}, {"GET", base + "/kb:1", ""}, {"PUT", base + "/kb:1/policy", `{}`}, {"POST", base + "/kb:1/revisions", `{}`}} {
			if w := request(route.method, route.path, key, route.body); w.Code != 403 {
				t.Fatal(role, route, w.Code)
			}
		}
	}
	if w := request("GET", base, "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request("GET", base+"/kb:1", "root-test", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "NEVER-EXPOSE") {
		t.Fatal("detail or redaction", w.Code, w.Body.String())
	}
	if w = request("PUT", base+"/kb:1/policy", "root-test", `{"expected_version":1,"expected_revision":0,"excluded":true,"reason":"review"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(knowledge.Documents(s.List())) != 0 {
		t.Fatal("exclusion not applied to training/vector source")
	}
	w = request("POST", base+"/kb:1/revisions", "root-test", `{"expected_version":1,"expected_revision":0,"resolution":"stale","verified":true,"reviewed":true}`)
	if w.Code != 409 {
		t.Fatal("stale write accepted", w.Code)
	}
	for _, bad := range []string{`{"expected_version":1,"expected_revision":1,"resolution":"x","verified":true}`, `{"expected_version":1,"expected_revision":1,"resolution":"x","verified":true,"reviewed":true,"engineer":"spoof"}`, `{} {}`} {
		if w = request("POST", base+"/kb:1/revisions", "root-test", bad); w.Code != 400 {
			t.Fatal("invalid body accepted", w.Code)
		}
	}
	w = request("POST", base+"/kb:1/revisions", "root-test", `{"expected_version":1,"expected_revision":1,"resolution":"fixed token=NEW-SECRET","verified":true,"reviewed":true}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	row, _ := s.Get("kb")
	if len(row.Feedback) != 2 || strings.Contains(row.Feedback[1].Resolution, "NEW-SECRET") || row.Feedback[1].Engineer != "root-admin (root)" || row.Feedback[0].Resolution != "original password=NEVER-EXPOSE" {
		t.Fatal("revision/actor/history incorrect")
	}
	w = request("GET", base+"?state=excluded&limit=1&offset=1", "root-test", "")
	var list struct {
		Total int        `json:"total"`
		Items []ragEntry `json:"items"`
	}
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || list.Total != 2 || len(list.Items) != 1 {
		t.Fatal("pagination", w.Body.String())
	}
	for _, route := range []string{base + "?state=bad", base + "?offset=-1", base + "?limit=101", base + "/kb:01"} {
		w = request("GET", route, "root-test", "")
		if w.Code != 400 && w.Code != 404 {
			t.Fatal("invalid parameter", route, w.Code)
		}
	}
	if w = request("PUT", base+"/kb:2/policy", "root-test", `{"expected_version":2,"expected_revision":1,"excluded":false,"reason":"approved"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	docs := knowledge.Documents(s.List())
	if len(docs) != 1 || docs[0].ID != "kb:2" {
		t.Fatal("restored wrong version")
	}
}
