package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"time"
)

// 원본 로그, 실행 코드, 자격 증명을 요약 요청에 포함하지 않는다.
func recoveryFacts(t core.GeneratedTask, i core.Incident) (string, bool) {
	if i.Demo || isLiveDemoTrainingIncident(i) || i.SecurityRule != nil || t.Fingerprint == "" || i.ID != t.IncidentID || i.Host != t.Host || i.Unit != t.Unit || !t.Executable || i.VerifiedAt == nil || i.Status != "resolved" || t.Verification == nil || !t.Verification.Recovered {
		return "", false
	}
	for j := len(t.Runs) - 1; j >= 0; j-- {
		r := t.Runs[j]
		if r.Mode != "execute" {
			continue
		}
		if r.ExitCode != 0 || r.Fingerprint != t.Fingerprint || r.At.After(t.Verification.At) {
			return "", false
		}
		return fmt.Sprintf("대상 서비스 %s, 실행 엔진 %s, 실행 시각 %s, 종료 코드 0, 복구 검증 시각 %s, 검증 상태 %s", t.Unit, t.Engine, r.At.Format(time.RFC3339), t.Verification.At.Format(time.RFC3339), t.Verification.State), true
	}
	return "", false
}

func (s *runbookService) registerRecoveryDraft(mux *http.ServeMux, root string, llm *llmSettings) {
	mux.HandleFunc("POST /api/tasks/{task}/resolution-draft", func(w http.ResponseWriter, r *http.Request) {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "관리자 권한이 필요합니다", 403)
			return
		}
		t, ok := s.findTask(r.PathValue("task"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		i, _ := s.store.Get(t.IncidentID)
		facts, ok := recoveryFacts(t, i)
		if !ok {
			http.Error(w, "검증된 복구 작업이 필요합니다", 409)
			return
		}
		cfg := llm.get()
		if cfg.URL == "" {
			http.Error(w, "Local LLM이 설정되지 않았습니다", 503)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		draft, err := (investigator.Client{Endpoint: cfg.URL, Model: cfg.Model, APIKey: llm.key(), Admit: llm.interactiveGate("proposer")}).Ask(ctx, "검증된 해결 지식 초안으로 조치와 검증 결과만 한국어로 짧게 정리해 주세요. 원인이나 구체적인 명령은 추측하지 마세요.", facts, nil)
		if err != nil {
			http.Error(w, "Local LLM 요약에 실패했습니다. 직접 작성할 수 있습니다.", 502)
			return
		}
		respond(w, 200, map[string]string{"draft": draft})
	})
}
