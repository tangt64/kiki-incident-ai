package main

import (
	"context"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"time"
)

// Preparation does not execute repairs. It confirms the real state, generates
// the supported artifact, then binds existing human or policy approval to it.
func (c *conversationCoordinator) prepareRecovery(ctx context.Context, inspections []core.NodeInspection) {
	if c.automation == nil || c.runbooks == nil {
		return
	}
	p := c.automation.get()
	if !p.Enabled || p.Paused || !p.policyAuthorized() {
		return
	}
	items := c.store.List()
	if len(items) == 0 {
		return
	}
	processed := 0
	start := c.preparationCursor % len(items)
	for step := 0; step < len(items) && processed < 5; step++ {
		i := items[(start+step)%len(items)]
		c.preparationCursor = (start + step + 1) % len(items)
		if i.Status == "resolved" || i.Demo || strings.HasPrefix(i.Host, "demo-") || (!inspectUnitPattern.MatchString(i.Unit) && !(c.runbooks.extendedEnabled() && containerID(i.Unit) != "") && i.Key != i.Host+"|monitoring") {
			continue
		}
		scope := p
		scope.Mode = "automatic"
		if scope.allows(i, time.Now()) != nil {
			continue
		}
		// Previously attempted repairs may be revalidated, never re-executed.
		fresh := false
		for _, check := range inspections {
			if check.Host == i.Host && check.Status != "unknown" && time.Since(check.At) <= 3*time.Minute {
				fresh = true
			}
		}
		if !fresh {
			continue
		}
		if i.Status != "open" && p.Mode != "autonomous" && i.AutopilotPolicyVersion == p.PolicyVersion && i.AutoApprovedAt != nil && time.Since(*i.AutoApprovedAt) < 15*time.Minute {
			continue
		}
		processed++
		if i.Key == i.Host+"|monitoring" {
			c.prepareResourceReview(i, inspections)
			c.prepareManagedDuplicateRecovery(ctx, p, i, inspections)
			continue
		}
		c.prepareIncident(ctx, p, i)
	}
}
func (c *conversationCoordinator) prepareIncident(ctx context.Context, p automationConfig, i core.Incident) {
	finish := c.activities.begin("autopilot", "ssh", "SSH 실제 서비스 상태 확인 → 장애 분석·런북 생성", c.activities.targets([]string{i.Host}))
	defer finish(nil)
	round := "autonomy-" + i.ID
	c.sayWithSource(round, "autopilot", i.Host, i.ID, "현재 SSH 서비스 상태 확인·자동 장애 분석 중", "coordination", "")
	decision := c.runbooks.assessResponse(ctx, i)
	if ctx.Err() != nil {
		return
	}
	if decision.Need == "unnecessary" {
		c.revalidatePastIncident(ctx, i, decision)
		return
	}
	for _, run := range i.RunbookRuns {
		if run.Mode == "execute" {
			return
		}
	}
	if i.Status == "open" {
		if _, err := c.store.Diagnose(i.ID); err != nil {
			c.say(round, "auditor", i.Host, i.ID, "자동 분석 실패: "+err.Error())
			return
		}
		i, _ = c.store.Get(i.ID)
	}
	if decision.Need == "required" && decision.ServiceState == "failed" {
		// This is a fresh observed fact, not an invented fault or an LLM claim.
		line, _ := json.Marshal(map[string]string{"_HOSTNAME": i.Host, "UNIT": i.Unit, "PRIORITY": "3", "MESSAGE": "SSH 확인: 서비스 failed 상태 · 자율 복구 사전 관측", "__REALTIME_TIMESTAMP": time.Now().UTC().Format(time.RFC3339Nano)})
		if _, err := c.store.Ingest(strings.NewReader(string(line)), "autopilot-ssh", i.Host, 1); err != nil {
			c.say(round, "auditor", i.Host, i.ID, "SSH 근거 저장 실패: "+err.Error())
			return
		}
		if _, err := c.store.Correlate(); err != nil {
			return
		}
		i, _ = c.store.Get(i.ID)
		decision.EvidenceCount = len(i.Evidence)
		decision.CheckedAt = time.Now().UTC()
	}
	if _, err := c.store.SetResponseDecision(i.ID, decision); err != nil {
		return
	}
	i, _ = c.store.Get(i.ID)
	if decision.Need != "required" {
		c.say(round, "auditor", i.Host, i.ID, "자동 분석 결과: "+decision.Reason)
		return
	}
	plan, err := remediationFor(i, c.runbooks)
	if err != nil || (plan.Kind != "service-restart-review" && plan.Kind != "container-start-review") {
		c.say(round, "auditor", i.Host, i.ID, "지원하는 자율 복구 절차가 없습니다. 생성 작업에서 조사·처리 범위를 확인하세요.")
		return
	}
	inventory, err := c.runbooks.inventoryFor(i)
	if err != nil {
		c.say(round, "auditor", i.Host, i.ID, "SSH 인벤토리 확인 실패: "+err.Error())
		return
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	if _, err = c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: i.ID, Engine: "ansible", Host: i.Host, Unit: i.Unit, Code: plan.RepairPlaybook, Fingerprint: fingerprint, Executable: true, Reason: "상시 감시가 실제 SSH 실패 상태를 확인해 생성한 복구 작업"}); err != nil {
		c.say(round, "auditor", i.Host, i.ID, "복구 작업 저장 실패: "+err.Error())
		return
	}
	c.say(round, "proposer", i.Host, i.ID, "실제 서비스 실패 상태를 확인했습니다. 복구 런북을 생성 작업에 저장했습니다.")
	if p.Mode == "observe" {
		return
	}
	if p.Mode != "autonomous" && (i.Status != "approved" || i.AutopilotApproved) {
		c.say(round, "auditor", i.Host, i.ID, "중 단계 · 장애별 사용자 승인 대기. 승인 후 점검·실행·복구 확인을 진행합니다.")
		return
	}
	current := c.automation.get()
	if current.PolicyVersion != p.PolicyVersion || current.Paused || !current.Enabled {
		return
	}
	if err := c.store.ApproveAutopilotPolicy(i.ID, fingerprint, p.PolicyVersion, p.PolicyApprovedBy, p.Mode == "autonomous"); err != nil {
		c.say(round, "auditor", i.Host, i.ID, "정책 실행 승인 기록 실패: "+err.Error())
		return
	}
	c.sayWithSource(round, "auditor", i.Host, i.ID, fmt.Sprintf("%s · 정책 %s · 승인자 %s · 생성 런북과 등록 노드에 실행 권한 연결", map[bool]string{true: "상 단계 자율 복구", false: "중 단계 사용자 승인 확인"}[p.Mode == "autonomous"], p.PolicyVersion, p.PolicyApprovedBy), "policy", "")
}
