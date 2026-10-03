package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestLLMConnectionProbeAndReset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"연결됨"}}]}`))
	}))
	defer server.Close()
	s, err := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.save(llmConfig{URL: server.URL + "/v1/chat/completions", Model: "test"}); err != nil {
		t.Fatal(err)
	}
	if got := s.test(context.Background()); got.State != "success" || got.CheckedAt.IsZero() {
		t.Fatalf("probe: %+v", got)
	}
	if err := s.save(llmConfig{}); err != nil {
		t.Fatal(err)
	}
	if got := s.testStatus(); got.State != "untested" {
		t.Fatalf("old status retained: %+v", got)
	}
}

func TestLLMSettingsPersistAndValidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "llm.json")
	s, err := openLLMSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	good := llmConfig{URL: "http://127.0.0.1:8080/v1/chat/completions", Model: "kiki-ops"}
	if err := s.save(good); err != nil {
		t.Fatal(err)
	}
	if err := s.save(llmConfig{URL: "http://192.0.2.1:8080/v1/chat/completions", Model: "bad"}); err == nil {
		t.Fatal("remote HTTP accepted")
	}
	reloaded, err := openLLMSettings(path)
	if err != nil || reloaded.get() != good {
		t.Fatalf("reloaded %+v: %v", reloaded.get(), err)
	}
}

func TestSettingsRequireAdministrator(t *testing.T) {
	s, err := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "automation.json"))
	if err != nil {
		t.Fatal(err)
	}
	registerSettingsRoutes(mux, "admin-token", s, auto, false, func() map[string]any { return map[string]any{"nodes": 2} })
	for _, method := range []string{"GET", "PUT"} {
		path := "/api/settings"
		if method == "PUT" {
			path += "/llm"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(`{"url":"http://127.0.0.1:8080/v1/chat/completions","model":"test"}`))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s got %d", method, w.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPut, "/api/settings/automation", strings.NewReader(`{"enabled":true}`))
	request.Header.Set("X-Incident-Token", "admin-token")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, request)
	if w.Code != http.StatusOK || !auto.get().Enabled {
		t.Fatalf("preference not saved without Ansible: %d %+v", w.Code, auto.get())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	request.Header.Set("X-Incident-Token", "admin-token")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"active":false`) || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("inactive preference not reported: %d %s", w.Code, w.Body.String())
	}
}
