package investigator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestDiagnoseUsesEvidenceAndVerifiedKnowledge(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path: %s", r.URL.Path)
		}
		var request struct {
			ChatTemplateKwargs map[string]bool `json:"chat_template_kwargs"`
			Messages           []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if len(request.Messages) != 2 || !strings.Contains(request.Messages[1].Content, "kubelet failed") || !strings.Contains(request.Messages[1].Content, "설정 수정") || !strings.HasPrefix(request.Messages[1].Content, "/no_think") || request.ChatTemplateKwargs["enable_thinking"] {
			t.Errorf("prompt: %+v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"런타임 연결 문제 가능성"}}]}`))
	}))
	defer server.Close()
	incident := core.Incident{Host: "node03", Unit: "kubelet.service", Evidence: []core.Evidence{{Time: time.Now(), Message: "kubelet failed"}}}
	related := []core.Incident{{Feedback: []core.Feedback{{Resolution: "설정 수정", Verified: true}}}}
	text, err := (Client{Endpoint: server.URL + "/v1/chat/completions", Model: "Qwen/Qwen3-4B-GGUF:Q4_K_M"}).Diagnose(context.Background(), incident, related)
	if err != nil || text != "런타임 연결 문제 가능성" {
		t.Fatalf("diagnosis=%q err=%v", text, err)
	}
}

func TestDiagnoseRejectsRemoteHTTP(t *testing.T) {
	_, err := (Client{Endpoint: "http://192.0.2.1:8080/v1/chat/completions"}).Diagnose(context.Background(), core.Incident{}, nil)
	if err == nil {
		t.Fatal("remote HTTP accepted")
	}
}

func TestServingAliasReturnsOperationalAnswerWithinBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ChatTemplateKwargs map[string]bool `json:"chat_template_kwargs"`
			Messages           []ChatMessage   `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			http.Error(w, "bad request", 400)
			return
		}
		thinking, present := request.ChatTemplateKwargs["enable_thinking"]
		if !present || thinking || !strings.HasPrefix(request.Messages[len(request.Messages)-1].Content, "/no_think") {
			t.Errorf("serving alias must disable reasoning: %+v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Operational answer"}}]}`))
	}))
	defer server.Close()
	client := Client{Endpoint: server.URL + "/v1/chat/completions", Model: "kiki-ops"}
	if _, err := client.Diagnose(context.Background(), core.Incident{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Ask(context.Background(), "status?", "", nil); err != nil {
		t.Fatal(err)
	}
}
