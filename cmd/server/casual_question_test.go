package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestCasualGreetingHasNoIncidentGrounding(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	llm, err := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := llm.save(llmConfig{URL: "http://127.0.0.1:1/v1/chat/completions", Model: "test"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAgentQuestionRoute(mux, store, llm)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/agent/question", strings.NewReader(`{"question":"안녕?"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	messages := store.RecentAgentMessages(2)
	if len(messages) != 2 || messages[1].Grounding != nil || messages[1].AgentName != "KIKI AI" || strings.Contains(messages[1].Text, "Incident") {
		t.Fatalf("unexpected greeting reply: %+v", messages)
	}
}

func TestSimpleConversationReplies(t *testing.T) {
	for _, tc := range []struct{ question, expected string }{
		{"안녕?", "안녕하세요"},
		{"고마워요!", "도움이 되었다니"},
		{"넌 누구야?", "KIKI Incident AI"},
		{"뭐 할 수 있어?", "node-1 상태"},
	} {
		answer, ok := simpleConversationReply(tc.question, "", "")
		if !ok || !strings.Contains(answer, tc.expected) {
			t.Fatalf("question %q: %q, %t", tc.question, answer, ok)
		}
	}
}

func TestSimpleConversationDoesNotCaptureOperationalQuestion(t *testing.T) {
	for _, input := range []struct{ question, host, incident string }{
		{"안녕, node-1 상태는?", "", ""},
		{"안녕", "node-1", ""},
		{"안녕", "", "inc-123"},
		{"node-1 상태 알려줘", "", ""},
		{"고마워, 장애 복구됐어?", "", ""},
		{"도움말, node-1 왜 장애야?", "", ""},
	} {
		if _, ok := simpleConversationReply(input.question, input.host, input.incident); ok {
			t.Fatalf("misclassified %+v", input)
		}
	}
}
