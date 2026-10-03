package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func registerAgentQuestionRoute(mux *http.ServeMux, store *core.Store, llm *llmSettings, activity ...*agentActivityRegistry) {
	mux.HandleFunc("POST /api/agent/question", func(w http.ResponseWriter, r *http.Request) {
		config := llm.get()
		if config.URL == "" {
			http.Error(w, "Local LLM이 설정되지 않았습니다", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Question string `json:"question"`
		}
		if !decode(w, r, &input) {
			return
		}
		question := strings.TrimSpace(input.Question)
		if question == "" || len([]rune(question)) > 1000 {
			http.Error(w, "질문은 1~1000자로 입력하세요", http.StatusBadRequest)
			return
		}
		var discussion strings.Builder
		for _, message := range store.RecentAgentMessages(12) {
			if message.Role == "user" || message.Role == "assistant" {
				continue
			}
			fmt.Fprintf(&discussion, "- %s (%s): %s\n", message.Role, message.Host, discussionShort(message.Text, 350))
		}
		evidence := askContext(store, question) + "\n최근 에이전트 의견 (운영 근거가 아닌 검토 의견):\n" + discussion.String()
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		client := investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}
		var activities *agentActivityRegistry
		if len(activity) > 0 {
			activities = activity[0]
		}
		finishActivity := activities.begin("auditor", "analysis", "사용자 질문의 운영 근거·협업 의견 검토", activities.allTargets())
		answer, err := client.Ask(ctx, "감사 에이전트로서 다음 질문에 답하세요. 앞선 에이전트 의견과 수집된 근거를 구분하고, 동의하거나 반대하면 이유를 밝히세요. 명령은 실행하지 마세요. 질문: "+question, evidence, nil)
		finishActivity(err)
		if err != nil {
			log.Printf("agent question failed: %v", err)
			http.Error(w, "Local LLM 답변을 가져오지 못했습니다: "+err.Error(), http.StatusBadGateway)
			return
		}
		round := fmt.Sprintf("question-%d", time.Now().UnixNano())
		asked, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: "user", Source: "user", Text: question})
		if err != nil {
			http.Error(w, "질문 기록 저장 실패", http.StatusInternalServerError)
			return
		}
		replied, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: "assistant", Source: "llm", Text: answer})
		if err != nil {
			http.Error(w, "답변 기록 저장 실패", http.StatusInternalServerError)
			return
		}
		respond(w, 200, map[string]any{"question": asked, "reply": replied})
	})
}
