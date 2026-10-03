package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestAgentQuestionPersistsAndUsesDiscussionContext(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || len(input.Messages) < 3 || !strings.Contains(input.Messages[1].Content, "재시작 반대") || !strings.Contains(input.Messages[len(input.Messages)-1].Content, "왜 보류") {
			t.Errorf("missing discussion or question: %+v", input.Messages)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"키 파일 누락 근거가 있어 재시작에 반대합니다."}}]}`))
	}))
	defer model.Close()
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddAgentMessage(core.AgentMessage{Role: "auditor", Source: "llm", Text: "재시작 반대"}); err != nil {
		t.Fatal(err)
	}
	llm, err := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "test"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAgentQuestionRoute(mux, store, llm)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/agent/question", strings.NewReader(`{"question":"왜 보류했나요?"}`))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("question %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	messages := store.RecentAgentMessages(10)
	if len(messages) != 5 || messages[1].Role != "user" || messages[2].Role != "assistant" || messages[3].Role != "user" || messages[4].Role != "assistant" {
		t.Fatalf("question history=%+v", messages)
	}
}
