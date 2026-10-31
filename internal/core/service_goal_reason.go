package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// GoalReasonContract limits verbalization to measured enums and policy facts.
// It describes a planning snapshot, never an execution or recovery outcome.
const GoalReasonContract = "observation-plan-v2"

func goalFact(value string, names map[string]string) string {
	if text, ok := names[value]; ok {
		return text
	}
	return "확인 불가"
}

func GoalReasonOptions(p ServiceProfile, o ServiceObservation) map[string]string {
	state := goalFact(o.State, map[string]string{"normal": "정상", "starting": "시작 중", "unhealthy": "기능 이상", "stopped": "중지", "missing": "누락"})
	runtime := goalFact(o.RuntimeState, map[string]string{"running": "동작 중", "exited": "종료", "stopped": "중지", "mounted": "마운트됨", "unmounted": "마운트 없음", "replicated": "복제 정상", "replica_missing": "replica 누락", "present": "존재"})
	functional := goalFact(o.FunctionalState, map[string]string{"passed": "통과", "failed": "실패", "skipped": "생략(통과 미확인)", "not_configured": "미설정(통과 미확인)"})
	configuration := goalFact(o.ConfigurationState, map[string]string{"valid": "일치", "invalid": "오류", "drift": "불일치", "not_configured": "미설정"})
	facts := "관찰: 서비스 " + state + ", 런타임 " + runtime + ", 기능 검사 " + functional + ", 설정 검사 " + configuration + ". "
	snapshotAt := o.CompletedAt
	if snapshotAt.IsZero() {
		snapshotAt = o.At
	}
	a := AssessServiceGoal(p, o, snapshotAt)
	blockers := map[string]string{"goal_missing": "목표 없음", "profile_or_resource_changed": "프로필 또는 대상 변경", "fresh_observation_required": "최신 관찰 필요", "verified_execution_identity_required": "실행 계정·identity 근거 부족", "observation_error": "관찰 오류", "configuration_error": "설정 오류", "valid_configuration_evidence_required": "유효한 설정 근거 필요", "configuration_finding_failed": "설정 검사 실패", "broker_identity_mismatch": "브로커 identity 불일치", "no_supported_failure_action": "지원되는 실패 조치 없음", "action_not_allowed_by_profile": "프로필에서 조치 불허"}
	why := []string{}
	for _, code := range a.HoldReasons {
		why = append(why, goalFact(code, blockers))
	}
	if len(why) == 0 {
		why = append(why, "추가 검토 필요")
	}
	options := map[string]string{
		"hold": facts + "판단: 보류(" + strings.Join(why, ", ") + "). 조치 제안 없음. 실행·복구 결과는 별도 이력으로 확인합니다.",
	}
	if a.Satisfied {
		options["satisfied"] = facts + "판단: 현재 관찰에서 목표 조건 충족. 이 관찰은 복구 실행 또는 복구 완료 이력을 뜻하지 않습니다."
	}
	if a.CandidateAction != "" {
		action := map[string]string{"start": "시작(start)", "restart": "재시작(restart)", "mount": "마운트(mount)", "add_replica": "지정 replica 추가(add_replica)"}[a.CandidateAction]
		if action != "" {
			options["propose"] = facts + "제안: " + action + ". 제안은 실행 결과가 아닙니다. 승인·실행·복구 검증은 별도 이력으로 확인합니다."
		}
	}
	return options
}

func ValidateGoalReason(p ServiceProfile, o ServiceObservation, plan GoalPlan) error {
	want, ok := GoalReasonOptions(p, o)[plan.Decision]
	if !ok || plan.Reason != want {
		return errors.New("plan reason must exactly match the observation-plan-v2 evidence contract; request a new plan")
	}
	return nil
}

// GoalReasonReferences are evidence selectors, not authority or model prose.
// The wire model chooses an exact supplied ID; the server renders its text.
func GoalReasonReferences(p ServiceProfile, o ServiceObservation) map[string]string {
	refs := map[string]string{}
	for decision, text := range GoalReasonOptions(p, o) {
		sum := sha256.Sum256([]byte(strings.Join([]string{GoalReasonContract, p.ID, p.Version, o.ID, decision, text}, "\x00")))
		refs[decision] = "why-" + hex.EncodeToString(sum[:12])
	}
	return refs
}

func ValidateGoalReasonReference(p ServiceProfile, o ServiceObservation, plan GoalPlan) error {
	want, ok := GoalReasonReferences(p, o)[plan.Decision]
	if !ok || plan.Reason != want {
		return errors.New("model reason must select the supplied observation-plan-v2 evidence ID")
	}
	return nil
}
