package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"time"
)

func (m *museumService) checkAutoPolicy(j museumJob) error {
	if !j.AutoContinue {
		return nil
	}
	if m.automation == nil || j.ProposedPolicy == "" || j.IncidentID == "" {
		return errors.New("자동 대안 정책 미확인")
	}
	p := m.automation.get()
	if !p.Enabled || p.Paused || p.Mode != "autonomous" || !p.policyAuthorized() || p.PolicyVersion != j.ProposedPolicy {
		return errors.New("자동 실행 정지 또는 정책 변경")
	}
	i, ok := m.store.Get(j.IncidentID)
	if !ok || i.Status == "resolved" || i.Unit != j.IncidentUnit || !i.LastSeen.Equal(j.ApprovedEvidence) {
		return errors.New("승인 이후 장애 근거 변경")
	}
	return p.allows(i, time.Now())
}

// 명시적으로 연속 실행이 승인된 단일 대안만 주기마다 한 단계씩 처리한다.
func (m *museumService) advanceAlternative(ctx context.Context, i core.Incident, d core.ResponseDecision, v *recoveryReview) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	var j museumJob
	for _, job := range m.data.Jobs {
		if job.IncidentID == i.ID && job.AutoContinue {
			j = m.visibleJobLocked(job)
			break
		}
	}
	m.mu.Unlock()
	if j.ID == "" || (d.Need == "unnecessary" && (j.Status == "approved" || j.Status == "checked")) {
		return false
	}
	v.Stage = "alternative"
	v.Job = j.ID
	v.Template = j.Snapshot.Template.Name
	v.Reason = "Museum 대안 · " + j.Status
	if err := m.checkAutoPolicy(j); err != nil {
		v.Reason = err.Error()
		return true
	}
	switch j.Status {
	case "approved", "checked":
		if d.ServiceState != "failed" || d.Source != "ssh-systemd" {
			v.Reason = "현재 서비스 실패를 확인하지 못해 대안 실행 보류"
			return true
		}
		mode := "check"
		if j.Status == "checked" {
			mode = "execute"
		}
		if _, err := m.startStage(j.ID, mode, j.Fingerprint); err != nil {
			v.Reason = err.Error()
		} else {
			v.Reason = "승인된 대안 · " + mode + " 시작"
		}
	case "succeeded":
		if m.runbooks == nil {
			v.Reason = "검증 서비스 미설정"
			return true
		}
		_, linked, err := m.confirmRecovery(ctx, j, j.Snapshot, "KIKI 재검증 에이전트")
		if err != nil {
			v.Reason = err.Error()
		} else if !linked {
			v.Reason = "실행 전후 근거 미충족 · 자동 종결 보류"
		} else {
			v.Reason = "대안 복구 검증 및 지식 저장 완료"
		}
	case "failed", "check_failed", "interrupted":
		v.Reason = "대안 1회 종료 · 반복 실행 금지, 담당자 검토 필요"
	}
	return true
}
