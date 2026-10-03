package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNaturalMonitoringProducesDeployableRulesAndLogQuery(t *testing.T) {
	store, _ := core.Open(t.TempDir() + "/state.json")
	store.RegisterNode("node-2", "192.0.2.22")
	mux := http.NewServeMux()
	registerObservabilityRoutes(mux, store, "root")
	r := httptest.NewRequest("POST", "/api/observability/plan", strings.NewReader(`{"host":"node-2","stack":"auto","question":"CPU 80% 이상 3분 nginx 로그 감시; rm -rf /"}`))
	r.Header.Set("X-Incident-Token", "root")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("plan %d %s", w.Code, w.Body)
	}
	var plan struct {
		Threshold float64           `json:"threshold"`
		Duration  string            `json:"duration"`
		Stack     string            `json:"stack"`
		LogQL     string            `json:"logql"`
		Files     map[string]string `json:"files"`
		Script    string            `json:"script"`
		Playbook  string            `json:"playbook"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Threshold != 80 || plan.Duration != "3m" || plan.Stack != "both" || !strings.Contains(plan.LogQL, `unit="nginx.service"`) {
		t.Fatalf("intent: %+v", plan)
	}
	if !strings.Contains(plan.Files["alerts.yml"], "for: 3m") || !strings.Contains(plan.Files["prometheus.yml"], "rule_files:") || !strings.Contains(plan.Files["compose.yml"], "./alerts.yml") || !strings.Contains(plan.Playbook, "monitoring.json") {
		t.Fatal("generated files not wired for deployment")
	}
	if strings.Contains(plan.Script, "rm -rf") {
		t.Fatal("raw question executed")
	}
	if _, err := obsTar(plan.Files); err != nil {
		t.Fatalf("shell bundle rejected: %v", err)
	}
	if err := obsFiles(t.TempDir(), observabilityBundle{Files: plan.Files, Playbook: plan.Playbook}); err != nil {
		t.Fatalf("ansible bundle rejected: %v", err)
	}
}
