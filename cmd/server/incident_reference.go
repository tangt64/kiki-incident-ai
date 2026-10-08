package main

import (
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"strings"
	"time"
)

func registerIncidentReferenceRoute(mux *http.ServeMux, store *core.Store) {
	mux.HandleFunc("GET /api/incidents/{id}/reference", func(w http.ResponseWriter, r *http.Request) {
		v, ok := store.IncidentQuestionSnapshot(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		respond(w, 200, map[string]any{"id": v.ID, "host": v.Host, "status": v.Status, "last_seen": v.LastSeen, "diagnosis": discussionShort(v.Diagnosis, 350), "decision": v.ResponseDecision, "verified_at": v.VerifiedAt, "evidence_count": len(v.Evidence)})
	})
	mux.HandleFunc("GET /api/incidents/search", func(w http.ResponseWriter, r *http.Request) {
		q, host := strings.TrimSpace(r.URL.Query().Get("q")), r.URL.Query().Get("host")
		if len([]rune(q)) > 120 || len(host) > 253 {
			http.Error(w, "검색어는 120자 이내로 입력하세요", 400)
			return
		}
		respond(w, 200, map[string]any{"items": store.SearchIncidents(q, host, 12)})
	})
}

func incidentReferenceContext(v core.Incident) string {
	var b strings.Builder
	fmt.Fprintf(&b, "조회 시각: %s\n사용자가 명시적으로 참조한 장애 (이 ID만 답변 대상으로 사용):\nID=%s 호스트=%s 유닛=%s 상태=%s 최근=%s 제목=%s 모의=%t\n", time.Now().UTC().Format(time.RFC3339), v.ID, v.Host, v.Unit, v.Status, v.LastSeen.Format(time.RFC3339), v.Title, v.Demo)
	fmt.Fprintf(&b, "분석 (%s): %s\n제안: %s\n승인자: %s\n", v.DiagnosisSource, v.Diagnosis, v.ActionProposal, v.ApprovedBy)
	if d := v.ResponseDecision; d != nil {
		fmt.Fprintf(&b, "복구 판단: %s; 이유: %s; 다음 행동: %s\n", d.Need, d.Reason, d.NextAction)
	}
	for _, e := range v.Evidence {
		fmt.Fprintf(&b, "근거 %s %s (%s): %s\n", e.EventID, e.Time.Format(time.RFC3339), e.Source, e.Message)
	}
	fmt.Fprintf(&b, "근거는 최근 최대 5건 발췌; 보관 근거=%d건. 생략된 근거가 있으며 전체 로그를 확인했다고 말하지 마세요.\n", v.ArchivedEvidenceCount)
	for _, run := range v.RunbookRuns {
		fmt.Fprintf(&b, "실행 기록 %s mode=%s runbook=%s target=%s exit=%d output=%s\n", run.At.Format(time.RFC3339), run.Mode, run.Runbook, run.Target, run.ExitCode, run.Output)
	}
	if len(v.RunbookRuns) == 0 {
		fmt.Fprintln(&b, "실행 기록 없음")
	}
	if v.VerifiedAt != nil {
		fmt.Fprintf(&b, "복구 검증 시각: %s\n", v.VerifiedAt.Format(time.RFC3339))
	} else {
		fmt.Fprintln(&b, "복구 검증 기록 없음. 명령 종료 코드 0만으로 해결 완료라 하지 마세요.")
	}
	for _, f := range v.Feedback {
		fmt.Fprintf(&b, "해결 피드백 검증=%t 담당=%s 결과=%s\n", f.Verified, f.Engineer, f.Resolution)
	}
	return b.String()
}
