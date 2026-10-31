package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestObservabilityPlanUsesRegisteredNodeAndFixedCommands(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("rocky-one", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerObservabilityRoutes(mux, store, "admin")
	makeRequest := func(body, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/observability/plan", strings.NewReader(body))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if got := makeRequest(`{"host":"rocky-one","stack":"both","question":"디스크; rm -rf /"}`, "viewer").Code; got != 403 {
		t.Fatalf("non admin: %d", got)
	}
	if got := makeRequest(`{"host":"other","stack":"both"}`, "admin").Code; got != 400 {
		t.Fatalf("unknown node: %d", got)
	}
	result := makeRequest(`{"host":"rocky-one","stack":"both","question":"디스크; rm -rf /"}`, "admin")
	if result.Code != 200 {
		t.Fatalf("plan: %d %s", result.Code, result.Body.String())
	}
	var plan struct {
		MetricKey string            `json:"metric_key"`
		Files     map[string]string `json:"files"`
		Script    string            `json:"script"`
		Playbook  string            `json:"playbook"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.MetricKey != "disk_percent" || plan.Files["alloy.alloy"] == "" || plan.Files["prometheus.yml"] == "" {
		t.Fatalf("incomplete plan: %+v", plan)
	}
	if strings.Contains(plan.Script, "rm -rf") || strings.Contains(plan.Files["compose.yml"], "rm -rf") {
		t.Fatal("question entered executable output")
	}
	if !strings.Contains(plan.Playbook, "when: not ansible_check_mode") {
		t.Fatal("check mode would try to start the stack before files are copied")
	}
	if !strings.Contains(plan.Playbook, "mode: '0755'") || !strings.Contains(plan.Playbook, "mode: '0644'") {
		t.Fatal("generated configuration would be unreadable by non-root containers")
	}
}
