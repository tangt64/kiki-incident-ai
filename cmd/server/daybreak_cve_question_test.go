package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentQuestionCVEUsesSelectedNodeEvidenceAndSeverity(t *testing.T) {
	called := false
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		var input struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			t.Error("bad model request")
		}
		var all strings.Builder
		for _, m := range input.Messages {
			all.WriteString(m.Content)
		}
		text := all.String()
		for _, needle := range []string{"CVE-2026-12345", "CRITICAL", "3.0-1", "3.0-2", "fixed는 수정판 제공"} {
			if !strings.Contains(text, needle) {
				t.Errorf("missing CVE grounding: %s", needle)
			}
		}
		if strings.Contains(text, "CVE-2026-99999") {
			t.Error("another node's CVE leaked into selected-node evidence")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"choices":[{"message":{"content":"선택 노드의 기록된 CVE와 공급자 수정판을 확인하세요."}}]}`))
	}))
	defer model.Close()
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	store.RegisterNode("selected-node", "192.0.2.1")
	store.RegisterNode("other-node", "192.0.2.2")
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, nil, nil)
	d.disk.Results["selected-node"] = securityResult{Host: "selected-node", CVE: &daybreakCVEScan{State: "complete", Total: 1, Vulnerabilities: []daybreakCVE{{CVE: "CVE-2026-12345", Severity: "CRITICAL", Package: "openssl", InstalledVersion: "3.0-1", FixedVersion: "3.0-2"}}}}
	d.disk.Results["other-node"] = securityResult{Host: "other-node", CVE: &daybreakCVEScan{State: "complete", Total: 1, Vulnerabilities: []daybreakCVE{{CVE: "CVE-2026-99999", Severity: "HIGH"}}}}
	llm, _ := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if e := llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "contract-test"}); e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerAgentQuestionRoute(mux, store, llm, &agentActivityRegistry{store: store, security: d})
	request := httptest.NewRequest("POST", "/api/agent/question", strings.NewReader(`{"question":"이 노드의 CVE와 수정 버전을 알려줘","host":"selected-node"}`))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, request)
	if w.Code != 200 || !called {
		t.Fatalf("model grounding route failed %d %s", w.Code, w.Body.String())
	}
}
