package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
)

func testAnalysisQueue(t *testing.T, s *core.Store) *analysis.Queue {
	t.Helper()
	q, err := analysis.New(context.Background(), s, analysis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	return q
}
func waitAnalysis(t *testing.T, q *analysis.Queue) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
}
func TestDiscussionDoesNotBlockRecoveryRoundAndStaleOutputIsHistorical(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	q := testAnalysisQueue(t, s)
	started, release := make(chan struct{}), make(chan struct{})
	c := &conversationCoordinator{store: s, analysisQueue: q}
	c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
		if role == "observer" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "分析结果", nil
	}
	check, _ := s.SaveInspection(core.NodeInspection{Host: "node", At: time.Now(), Status: "normal", Summary: "facts"})
	done := make(chan struct{})
	go func() { c.round(context.Background(), "test", []core.NodeInspection{check}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("round waited for model")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	newCheck, _ := s.SaveInspection(core.NodeInspection{Host: "node", At: time.Now().Add(time.Second), Status: "critical", Summary: "new facts"})
	// Deterministic facts are visible while analysis is still blocked.
	if len(s.RecentAgentMessages(20)) == 0 {
		t.Fatal("rules were suppressed by model discussion")
	}
	close(release)
	waitAnalysis(t, q)
	for _, m := range s.RecentAgentMessages(20) {
		if m.Source == "llm" {
			t.Fatal("obsolete discussion published", m)
		}
	}
	if checks := s.Inspections("node", 1); checks[0].ID != newCheck.ID || checks[0].Status != "critical" {
		t.Fatal(checks)
	}
	if job, _ := s.LatestAnalysis("discussion:fleet"); job.State != "stale" {
		t.Fatal(job)
	}
}
func TestDiscussionCannotPublishAcrossPolicyChanges(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	q := testAnalysisQueue(t, s)
	auto, _ := openAutomationSettings(filepath.Join(t.TempDir(), "automation.json"))
	started, release := make(chan struct{}), make(chan struct{})
	c := &conversationCoordinator{store: s, automation: auto, analysisQueue: q, respond: func(ctx context.Context, role, facts, prior string) (string, error) {
		if role == "observer" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "policy opinion", nil
	}}
	c.discuss(context.Background(), "test", nil, core.Incident{}, remediationPlan{}, errors.New("held"))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model worker did not start")
	}
	if err := auto.save(automationConfig{Paused: true}); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitAnalysis(t, q)
	if len(s.RecentAgentMessages(20)) != 0 {
		t.Fatal("old policy analysis published")
	}
}
func TestServiceProfileAPIRequiresAdminAndCannotEnableExecution(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	q := testAnalysisQueue(t, s)
	mux := http.NewServeMux()
	registerServiceProfiles(mux, s, q)
	body := `{"name":"Generic service","resource":{"host":"node","kind":"podman-container","name":"web","mode":"rootless","owner":"alice"}}`
	send := func(role, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/api/service-profiles/web", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := send("operator", body); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := send("admin", body); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var payload map[string]any
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/service-profiles", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["capabilities"].(map[string]any)["recovery_enabled"] != false {
		t.Fatal(payload)
	}
	if w := send("admin", strings.Replace(body, `"name":`, `"mode":"autonomous","name":`, 1)); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
}
