package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"time"
)

const cpuReviewScript = "#!/bin/sh\nset -eu\n# Read-only CPU investigation; process names only, no command-line secrets.\ntop -b -n 2 -d 1 | head -80\nps -eo pid,comm,pcpu,pmem --sort=-pcpu | head -16\ncat /proc/loadavg\n"

func (c *conversationCoordinator) prepareResourceReview(i core.Incident, checks []core.NodeInspection) {
	if managedDuplicateIncident(i) {
		return
	}
	for _, check := range checks {
		if check.Host != i.Host || time.Since(check.At) > 3*time.Minute || check.Metrics["cpu_percent"] < 90 {
			continue
		}
		messages := []string{}
		for _, e := range check.Evidence {
			if e.Source == "cpu-inspection" {
				messages = append(messages, e.Message)
			}
		}
		if len(messages) == 0 {
			return
		}
		address, _, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
		if err != nil {
			return
		}
		d := core.ResponseDecision{Need: "investigate", Runbook: "inspect", Source: "ssh-procfs", Address: address, CheckedAt: time.Now().UTC(), EvidenceCount: len(i.Evidence), Reason: fmt.Sprintf("CPU %.1f%% · 짧은 구간의 프로세스 조사: %s", check.Metrics["cpu_percent"], strings.Join(messages, "; ")), NextAction: "상위 프로세스·소속 서비스의 반복 실행 및 업무 영향을 확인하세요. 프로세스 종료·서비스 변경은 별도 검토가 필요합니다."}
		if err = c.store.RecordObservedDiagnosis(i.ID, d); err != nil {
			return
		}
		code := cpuReviewScript
		fingerprint := playbookFingerprint([]byte(code), []byte(address))
		_, err = c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: i.ID, Host: i.Host, Unit: i.Unit, Engine: "shell", Code: code, Fingerprint: fingerprint, Executable: false, Reason: "CPU 원인 조사 참고 스크립트입니다. 실제 짧은 구간의 프로세스·소속 서비스 조사는 상시 감시에서 수행했습니다. 임의 종료·재시작은 포함하지 않습니다."})
		if err == nil {
			c.sayWithSource("resource-"+i.ID, "observer", i.Host, i.ID, "CPU 과부하의 상위 프로세스·소속 서비스를 SSH로 조사했습니다. 장애 상세에 실측 근거와 생성 작업에 읽기 전용 조사 스크립트를 저장했습니다.", "ssh-procfs", "")
		}
	}
}

func runtimeFailureEvidence(i core.Incident) bool {
	for _, e := range i.Evidence {
		text := strings.ToLower(e.Message)
		for _, pattern := range []string{"failed with result", "failed to start", "entered failed", "main process exited", "service failed", "서비스 failed 상태", "실패한 서비스:", "실패한 유닛:"} {
			if strings.Contains(text, pattern) {
				return true
			}
		}
	}
	return false
}

func (c *conversationCoordinator) revalidatePastIncident(ctx context.Context, i core.Incident, first core.ResponseDecision) {
	// Positive health observations are required; missing/deleted units never pass.
	if first.Source != "ssh-systemd" && first.Source != "ssh-podman" {
		return
	}
	if err := c.store.RecordObservedDiagnosis(i.ID, first); err != nil {
		return
	}
	if !runtimeFailureEvidence(i) {
		return
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	second := c.runbooks.assessResponse(ctx, i)
	if second.Need != "unnecessary" || second.Source != first.Source || second.Address != first.Address || second.ServiceState != first.ServiceState {
		return
	}
	second.Source += "-revalidated"
	second.Reason = "과거 실행 상태 장애 재검증 완료 · 두 번의 SSH 점검에서 " + second.ServiceState + " 정상 상태를 확인했습니다."
	second.NextAction = "완료 이력 확인 · 애플리케이션 기능은 별도 점검"
	if err := c.store.ReconcileObservedRecovery(i.ID, second); err == nil {
		c.sayWithSource("revalidate-"+i.ID, "auditor", i.Host, i.ID, second.Reason+" 복구 명령을 실행한 기록과 구분하여 관측 복구로 저장했습니다.", "verification", "")
	}
}
