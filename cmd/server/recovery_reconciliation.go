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
		if check.Host != i.Host || check.NodeID != "" && i.NodeID != "" && check.NodeID != i.NodeID || time.Since(check.At) > 3*time.Minute || check.At.After(time.Now().Add(time.Minute)) {
			continue
		}
		resources := []string{}
		for _, metric := range []struct{ key, label string }{{"cpu_percent", "CPU"}, {"memory_percent", "메모리"}, {"disk_percent", "디스크"}} {
			if value := check.Metrics[metric.key]; value >= 90 {
				resources = append(resources, fmt.Sprintf("%s %.1f%%", metric.label, value))
			}
		}
		if len(resources) == 0 {
			continue
		}
		messages := []string{}
		source := "metrics"
		for _, e := range check.Evidence {
			if e.Source == "cpu-inspection" || e.Source == "procfs" || e.Source == "prometheus" {
				messages = append(messages, e.Message)
				if e.Source == "cpu-inspection" || e.Source == "procfs" {
					source = "ssh-procfs"
				}
			}
		}
		if len(messages) == 0 {
			return
		}
		address, _, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
		if err != nil {
			return
		}
		d := core.ResponseDecision{Need: "investigate", Runbook: "inspect", Source: source, Address: address, CheckedAt: time.Now().UTC(), EvidenceCount: len(i.Evidence), Reason: strings.Join(resources, " · ") + " · 수집된 자원 지표: " + strings.Join(messages, "; "), NextAction: "디스크·메모리·상위 프로세스와 업무 영향을 조사하세요. 파일 삭제·프로세스 종료·서비스 변경은 원인 확인과 별도 승인이 필요합니다."}
		if err = c.store.RecordObservedDiagnosis(i.ID, d); err != nil {
			return
		}
		code := cpuReviewScript
		if check.Metrics["memory_percent"] >= 90 || check.Metrics["disk_percent"] >= 90 {
			code += "df -h /\ndf -i /\nfree -m\n"
		}
		fingerprint := playbookFingerprint([]byte(code), []byte(address))
		_, err = c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: i.ID, Host: i.Host, Unit: i.Unit, Engine: "shell", Code: code, Fingerprint: fingerprint, Executable: false, Reason: "자원 이상 원인 조사 참고 스크립트입니다. 수집된 지표를 바탕으로 추가 조사할 항목을 제공합니다. 담당자 검토용이며 자동 실행하지 않습니다."})
		if err == nil {
			c.sayWithSource("resource-"+i.ID, "observer", i.Host, i.ID, "수집된 자원 지표에서 이상을 확인했습니다. 장애 상세에 관측 근거와 생성 작업에 읽기 전용 조사 참고 스크립트를 저장했습니다. 원인 확정과 변경 조치는 담당자 검토가 필요합니다.", source, "")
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
	if !runtimeFailureEvidence(i) || i.SecurityRule != nil || i.ClusterProvider != "" || restartBarrier(i) != "" {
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
	latest, ok := c.store.Get(i.ID)
	if !ok || !latest.LastSeen.Equal(i.LastSeen) || len(latest.RunbookRuns) != len(i.RunbookRuns) || ctx.Err() != nil {
		return
	}
	if c.automation != nil {
		policy := c.automation.get()
		if !policy.Enabled || policy.Paused || policy.Mode == "observe" {
			return
		}
		if err := policy.allows(latest, time.Now()); err != nil {
			return
		}
	}
	second.Source += "-revalidated"
	second.Reason = "과거 실행 상태 장애 재검증 완료 · 두 번의 SSH 점검에서 " + second.ServiceState + " 정상 상태를 확인했습니다."
	second.NextAction = "완료 이력 확인 · 애플리케이션 기능은 별도 점검"
	if err := c.store.ReconcileObservedRecovery(i.ID, second); err == nil {
		c.sayWithSource("revalidate-"+i.ID, "auditor", i.Host, i.ID, second.Reason+" 복구 명령을 실행한 기록과 구분하여 관측 복구로 저장했습니다.", "verification", "")
	}
}
