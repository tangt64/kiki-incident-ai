package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/investigator"
)

type llmConfig struct {
	URL   string `json:"url"`
	Model string `json:"model"`
}

type llmSettings struct {
	budget      inferenceBudget
	mu          sync.RWMutex
	path        string
	value       llmConfig
	apiKey      string
	lastTest    llmTestStatus
	lastRequest llmTestStatus
	health      localModelHealth
	attempts    agentInferenceAttempts
	changedAt   time.Time
	lastSuccess time.Time
}

type llmTestStatus struct {
	State     string    `json:"state"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	LatencyMS int64     `json:"latency_ms,omitempty"`
	Error     string    `json:"error,omitempty"`
}

func openLLMSettings(path string) (*llmSettings, error) {
	s := &llmSettings{path: path, value: llmConfig{URL: os.Getenv("INCIDENT_LLM_URL"), Model: os.Getenv("INCIDENT_LLM_MODEL")}, apiKey: os.Getenv("INCIDENT_LLM_API_KEY")}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.value); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *llmSettings) get() llmConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.value
}

func (s *llmSettings) key() string { return s.apiKey }

func (s *llmSettings) testStatus() llmTestStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lastTest.State == "" {
		return llmTestStatus{State: "untested"}
	}
	return s.lastTest
}

func (s *llmSettings) test(ctx context.Context) llmTestStatus {
	config := s.get()
	started := time.Now()
	status := llmTestStatus{State: "success"}
	_, err := (investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: s.key(), Admit: s.interactiveGate("investigator")}).Ask(ctx, "연결 확인에 짧게 답하세요.", "설정 페이지의 연결 테스트입니다.", nil)
	status.CheckedAt = time.Now().UTC()
	status.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		status.State = "failed"
		status.Error = err.Error()
	}
	s.mu.Lock()
	if s.value == config {
		s.lastTest = status
		s.lastRequest = status
		if err == nil {
			s.lastSuccess = status.CheckedAt
		}
	}
	s.mu.Unlock()
	return status
}

func validLLMConfig(v llmConfig) error {
	v.URL = strings.TrimSpace(v.URL)
	v.Model = strings.TrimSpace(v.Model)
	if v.URL == "" {
		return nil
	}
	if len(v.URL) > 2048 || len(v.Model) > 100 || v.Model == "" {
		return errors.New("LLM URL과 모델명을 확인하세요")
	}
	u, err := url.Parse(v.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/chat/completions" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("LLM URL은 /v1/chat/completions의 HTTP(S) 주소여야 합니다")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("HTTP LLM은 localhost 또는 루프백 주소만 허용합니다")
		}
	}
	return nil
}

func (s *llmSettings) save(v llmConfig) error {
	v.URL, v.Model = strings.TrimSpace(v.URL), strings.TrimSpace(v.Model)
	if err := validLLMConfig(v); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".llm-settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.value = v
	s.lastTest = llmTestStatus{}
	s.lastRequest = llmTestStatus{}
	s.health = localModelHealth{}
	s.changedAt = time.Now().UTC()
	return nil
}

func registerSettingsRoutes(mux *http.ServeMux, root string, llm *llmSettings, automation *automationSettings, executionReady bool, serverInfo func() map[string]any) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
			return true
		}
		http.Error(w, "administrator token required", http.StatusForbidden)
		return false
	}
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		policy := automation.get()
		respond(w, 200, map[string]any{"llm": llm.get(), "llm_test": llm.testStatus(), "automation": map[string]any{"non_systemd": policy.NonSystemd, "enabled": policy.Enabled, "mode": policy.Mode, "paused": policy.Paused, "execution_ready": executionReady, "active": policy.Enabled && !policy.Paused && policy.Mode != "observe" && executionReady, "scope": "registered systemd services"}, "server": serverInfo()})
	})
	mux.HandleFunc("PUT /api/settings/llm", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input llmConfig
		if !decode(w, r, &input) {
			return
		}
		if err := llm.save(input); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, 200, llm.get())
	})
	mux.HandleFunc("POST /api/settings/llm/test", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if llm.get().URL == "" {
			http.Error(w, "Local LLM is not configured", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		respond(w, 200, llm.test(ctx))
	})
	mux.HandleFunc("PUT /api/settings/automation", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input struct {
			Enabled bool `json:"enabled"`
		}
		if !decode(w, r, &input) {
			return
		}
		value := automation.get()
		value.Enabled = input.Enabled
		if err := automation.save(value); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		respond(w, 200, input)
	})
}
