package investigator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAskSendsGroundedQuestionAndHistory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []ChatMessage `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if len(body.Messages) != 4 || !strings.Contains(body.Messages[1].Content, "inc-123") || body.Messages[2].Content != "앞 질문" || body.Messages[3].Content != "/no_think\n현재 상태?" {
			t.Errorf("unexpected messages: %+v", body.Messages)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"근거 inc-123에 따르면 장애입니다."}}]}`))
	}))
	defer server.Close()
	client := Client{Endpoint: server.URL + "/v1/chat/completions", HTTP: server.Client()}
	answer, err := client.Ask(context.Background(), "현재 상태?", "inc-123", []ChatMessage{{Role: "user", Content: "앞 질문"}})
	if err != nil || !strings.Contains(answer, "inc-123") {
		t.Fatalf("answer=%q err=%v", answer, err)
	}
}

func TestAskRejectsRemotePlainHTTP(t *testing.T) {
	client := Client{Endpoint: "http://192.0.2.1:8080/v1/chat/completions"}
	if _, err := client.Ask(context.Background(), "질문", "근거", nil); err == nil {
		t.Fatal("remote HTTP accepted")
	}
}

func TestDebateBudgetAndTruncation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req["max_tokens"] != float64(192) {
			t.Errorf("bad debate budget: %v", err)
		}
		w.Write([]byte("{\"choices\":[{\"finish_reason\":\"length\",\"message\":{\"content\":\"partial\"}}]}"))
	}))
	defer server.Close()
	c := Client{Endpoint: server.URL + "/v1/chat/completions"}
	if v, err := c.Debate(context.Background(), "inspect", "facts"); err == nil || v != "" {
		t.Fatal("truncated conclusion accepted")
	}
}
