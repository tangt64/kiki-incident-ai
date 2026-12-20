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
			Question   string `json:"question"`
			Host       string `json:"host"`
			IncidentID string `json:"incident_id"`
		}
		if !decode(w, r, &input) {
			return
		}
		question := strings.TrimSpace(input.Question)
		if question == "" || len([]rune(question)) > 1000 {
			http.Error(w, "질문은 1~1000자로 입력하세요", http.StatusBadRequest)
			return
		}
		if answer, ok := simpleConversationReply(question, input.Host, input.IncidentID); ok {
			round := fmt.Sprintf("question-%d", time.Now().UnixNano())
			asked, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: "user", Source: "user", Text: question})
			if err != nil {
				http.Error(w, "질문 기록 저장 실패", http.StatusInternalServerError)
				return
			}
			replied, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: "assistant", AgentName: "KIKI AI", Source: "conversation", Text: answer})
			if err != nil {
				http.Error(w, "답변 기록 저장 실패", http.StatusInternalServerError)
				return
			}
			respond(w, 200, map[string]any{"question": asked, "reply": replied})
			return
		}
		var referenced core.Incident
		if input.IncidentID != "" {
			var ok bool
			referenced, ok = store.IncidentQuestionSnapshot(input.IncidentID)
			if !ok {
				http.Error(w, "참조한 장애를 찾을 수 없습니다", 404)
				return
			}
			if input.Host != "" && input.Host != referenced.Host {
				http.Error(w, "선택 노드와 참조 장애의 노드가 다릅니다. 대상을 다시 선택하세요", 400)
				return
			}
			input.Host = referenced.Host
			question = "참조 장애: " + referenced.ID + ". 질문: " + question
		}
		if input.Host != "" && input.IncidentID == "" {
			found := false
			for _, n := range store.Nodes() {
				if n.Registered && n.Host == input.Host {
					found = true
				}
			}
			if !found {
				http.Error(w, "선택한 등록 노드를 찾을 수 없습니다", 400)
				return
			}
			question = "선택 노드: " + input.Host + ". 해당 노드를 우선하여 답하세요. 질문: " + question
		}
		if input.IncidentID != "" {
			question = "선택 노드: " + input.Host + ". " + question
		}
		var discussion strings.Builder
		for _, message := range store.RecentAgentMessages(12, input.Host) {
			if (input.Host != "" && message.Host != input.Host) || (input.IncidentID != "" && message.IncidentID != input.IncidentID) {
				continue
			}
			if message.Role == "user" || message.Role == "assistant" {
				continue
			}
			fmt.Fprintf(&discussion, "- %s (%s): %s\n", message.Role, message.Host, discussionShort(message.Text, 350))
		}
		contextAsOf := time.Now().UTC()
		evidence := ""
		if input.IncidentID != "" {
			evidence = incidentReferenceContext(referenced)
		} else {
			evidence = askContext(store, question)
		}
		evidence += "\n최근 에이전트 의견 (운영 근거가 아닌 검토 의견):\n" + discussion.String()
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		client := investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}
		var activities *agentActivityRegistry
		if len(activity) > 0 {
			activities = activity[0]
		}
		if activities != nil && activities.security != nil {
			evidence += activities.security.evidence(strings.TrimSpace(input.Host + " " + question))
		}
		targets := activities.allTargets()
		if input.Host != "" {
			targets = activities.targets([]string{input.Host})
		}
		finishActivity := activities.begin("auditor", "analysis", "사용자 질문의 운영 근거·협업 의견 검토", targets)
		limited, release, gateErr := llm.acquire(ctx, "investigator", false)
		if gateErr != nil {
			http.Error(w, gateErr.Error(), http.StatusServiceUnavailable)
			return
		}
		defer release()
		answer, err := client.Ask(limited, "질문의 의도를 먼저 파악하세요. 인사·감사·사용법 같은 일반 대화에는 짧고 자연스럽게 답하며 운영 근거, 장애 ID, 확인 제한 목록을 덧붙이지 마세요. 노드 상태·장애·조치에 관한 질문이면 감사 에이전트로서 앞선 에이전트 의견과 수집된 근거를 구분하고, 동의하거나 반대하면 이유를 밝히세요. 설정 점검의 high/medium과 CVE 공급자 심각도 CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN을 구분하고 임의 위험점수를 만들지 마세요. CVE의 fixed는 수정판 제공이며 설치 완료가 아닙니다. 설치 버전·수정 버전·DB 시각과 검사 제한을 근거로 답하고 미검사를 정상으로 단정하지 마세요. 선택한 노드의 결과만 답하고 실제 확인 제한 항목을 명시하세요. 명시한 참조 장애 ID가 있으면 그 장애만 답변하고, 분석·조사·실행·복구 검증을 구분하세요. 운영 판단을 내릴 때만 해당 ID와 근거 ID를 포함하며 근거가 없으면 확인하지 못했다고 밝히세요. 제공된 자료와 무관한 일반 지식은 추측하지 마세요. 명령은 실행하지 마세요. 질문: "+question, evidence, nil)
		finishActivity(err)
		if err != nil {
			log.Printf("agent question failed: %v", err)
			http.Error(w, "Local LLM 답변을 가져오지 못했습니다: "+err.Error(), http.StatusBadGateway)
			return
		}
		round := fmt.Sprintf("question-%d", time.Now().UnixNano())
		asked, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Host: input.Host, IncidentID: input.IncidentID, Role: "user", Source: "user", Text: question})
		if err != nil {
			http.Error(w, "질문 기록 저장 실패", http.StatusInternalServerError)
			return
		}
		grounding := &core.AnswerGrounding{AsOf: contextAsOf, IncidentIDs: []string{}, EvidenceIDs: []string{}, Limits: []string{"수집 근거 발췌를 사용한 답변이며 현재 원격 상태를 새로 검사한 결과가 아닙니다."}}
		if input.IncidentID != "" {
			grounding.IncidentIDs = append(grounding.IncidentIDs, referenced.ID)
			for _, e := range referenced.Evidence {
				if e.EventID != "" {
					grounding.EvidenceIDs = append(grounding.EvidenceIDs, e.EventID)
				}
			}
			if referenced.VerifiedAt == nil {
				grounding.Limits = append(grounding.Limits, "복구 검증 기록 없음")
			}
		} else {
			for _, line := range strings.Split(evidence, "\n") {
				parts := strings.Fields(line)
				if len(parts) > 1 && parts[0] == "-" && strings.HasPrefix(parts[1], "ID=inc-") {
					id := strings.TrimPrefix(parts[1], "ID=")
					if strings.Contains(answer, id) {
						grounding.IncidentIDs = append(grounding.IncidentIDs, id)
					}
				}
				if len(parts) > 1 && parts[0] == "근거" && parts[1] != "" && strings.Contains(answer, parts[1]) {
					grounding.EvidenceIDs = append(grounding.EvidenceIDs, parts[1])
				}
			}
			if len(grounding.IncidentIDs) > 0 || len(grounding.EvidenceIDs) > 0 {
				grounding.Limits = append(grounding.Limits, "전체 로그를 조회한 답변이 아닙니다. 정확한 장애는 @로 선택하세요.")
			} else {
				grounding = nil
			}
		}
		name := "감사 에이전트 · 답변"
		if input.Host == "" && input.IncidentID == "" && grounding == nil {
			name = "KIKI AI"
		}
		replied, err := store.AddAgentMessage(core.AgentMessage{RoundID: round, Host: input.Host, IncidentID: input.IncidentID, Role: "assistant", AgentName: name, Source: "llm", Text: answer, Grounding: grounding})
		if err != nil {
			http.Error(w, "답변 기록 저장 실패", http.StatusInternalServerError)
			return
		}
		respond(w, 200, map[string]any{"question": asked, "reply": replied})
	})
}
