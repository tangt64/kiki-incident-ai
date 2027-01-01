package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
)

const autoRepairRunbookID = "generated-service-restart"

type conversationCoordinator struct {
	crew               crewLog
	sweep              *recoverySweep
	monitorStatus      func() any
	autopilot          *autopilotRuntime
	activities         *agentActivityRegistry
	agents             *agentRegistry
	store              *core.Store
	runbooks           *runbookService
	automation         *automationSettings
	llm                *llmSettings
	respond            func(context.Context, string, string, string) (string, error)
	analysisQueue      *analysis.Queue
	discussionInterval time.Duration
}

func (c *conversationCoordinator) say(round, role, host, incidentID, message string) {
	c.sayWithSource(round, role, host, incidentID, message, "rules", "")
}

func (c *conversationCoordinator) sayWithSource(round, role, host, incidentID, message, source, contextHash string) {
	// A role only speaks again when its conclusion for the same target changes.
	for messages := c.store.RecentAgentMessages(100); len(messages) > 0; {
		previous := messages[len(messages)-1]
		messages = messages[:len(messages)-1]
		if previous.Role == role && previous.Host == host && previous.IncidentID == incidentID {
			if previous.Text == message {
				return
			}
			break
		}
	}
	if _, err := c.store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: role, Host: host, IncidentID: incidentID, Text: message, Source: source, ContextHash: contextHash}); err != nil {
		log.Printf("agent conversation: %v", err)
	}
}

func (c *conversationCoordinator) audit(incident core.Incident, plan remediationPlan, inspections []core.NodeInspection) error {
	if err := c.runbooks.storage.guard(); err != nil {
		return err
	}
	if c.automation.get().policyAuthorized() {
		if current, ok := c.store.Get(incident.ID); ok {
			incident = current
		}
		if incident.Status == "resolved" {
			return fmt.Errorf("장애 복구 확인이 이미 완료됐습니다")
		}
	}
	if b := restartBarrier(incident); b != "" {
		return fmt.Errorf("%s", b)
	}
	if b := c.sweep.guard(incident); b != "" {
		return fmt.Errorf("%s", b)
	}
	if err := c.automation.get().allows(incident, time.Now()); err != nil {
		return err
	}
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") {
		return fmt.Errorf("모의 Incident는 원격 실행 대상이 아닙니다")
	}
	managed := plan.Kind == "managed-duplicate-retire" && managedDuplicateIncident(incident)
	container := plan.Kind == "container-start-review" && containerID(incident.Unit) != ""
	if (managed || container) && !c.runbooks.extendedEnabled() {
		return fmt.Errorf("systemd 외 장애 처리가 꺼져 있습니다")
	}
	if (plan.Kind != "service-restart-review" && !managed && !container) || plan.RepairPlaybook == "" {
		return fmt.Errorf("서비스 실패 복구 Playbook이 없습니다")
	}
	if !managed && missingKeyPath(incident) != "" {
		return fmt.Errorf("필수 키 파일 누락: 먼저 파일을 복구해야 합니다")
	}
	for _, evidence := range incident.Evidence {
		if managed {
			break
		}
		lower := strings.ToLower(evidence.Message)
		for _, blocker := range []string{"no such file", "permission denied", "configuration error", "syntax error", "dependency failed"} {
			if strings.Contains(lower, blocker) {
				return fmt.Errorf("재시작으로 해결되지 않는 %q 근거가 있습니다", blocker)
			}
		}
	}
	if incident.Status != "approved" || incident.ApprovedBy == "" {
		return fmt.Errorf("담당자 Incident 승인이 필요합니다")
	}
	if !c.automation.get().Enabled {
		return fmt.Errorf("자동 복구가 설정에서 꺼져 있습니다")
	}
	if !c.runbooks.execution {
		return fmt.Errorf("서버의 Ansible 실행 설정이 꺼져 있습니다")
	}
	if !container && (incident.LastSeen.IsZero() || time.Since(incident.LastSeen) > 15*time.Minute || time.Until(incident.LastSeen) > 5*time.Minute) {
		return fmt.Errorf("15분 이내의 서비스 실패 근거가 필요합니다")
	}
	inspected := false
	for _, inspection := range inspections {
		if inspection.Host == incident.Host && inspection.Status != "unknown" && time.Since(inspection.At) <= 3*time.Minute {
			inspected = true
			break
		}
	}
	if !inspected {
		return fmt.Errorf("이번 점검 주기의 노드 근거가 부족합니다")
	}
	for _, node := range c.store.Nodes() {
		if node.Host == incident.Host && node.Registered && node.Address != "" && core.IncidentMatchesNode(incident, node) {
			goto registered
		}
	}
	return fmt.Errorf("주소가 등록된 노드가 아닙니다")
registered:
	policyConfig := c.automation.get()
	if policyConfig.policyAuthorized() && policyConfig.Mode != "autonomous" && incident.AutopilotApproved {
		return fmt.Errorf("중 단계에는 장애별 사용자 승인이 필요합니다. 이전 상 단계의 정책 승인만으로 실행하지 않습니다")
	}
	if policyConfig.policyAuthorized() && incident.AutopilotPolicyVersion != policyConfig.PolicyVersion {
		return fmt.Errorf("정책이 변경됐습니다. 현재 정책의 근거·실행 범위 재확인이 필요합니다")
	}
	if policyConfig.Mode == "autonomous" && (!policyConfig.policyAuthorized() || incident.AutopilotPolicyVersion != policyConfig.PolicyVersion) {
		return fmt.Errorf("현재 관리자 정책에 연결된 자율 복구 승인이 필요합니다")
	}
	if policyConfig.Mode == "autonomous" && !managed && !container && (incident.ResponseDecision == nil || incident.ResponseDecision.Source != "ssh-systemd" || incident.ResponseDecision.Need != "required" || incident.ResponseDecision.ServiceState != "failed" || time.Since(incident.ResponseDecision.CheckedAt) > 3*time.Minute || time.Until(incident.ResponseDecision.CheckedAt) > 5*time.Second) {
		return fmt.Errorf("최근 3분 이내 SSH로 확인한 서비스 failed 근거가 필요합니다")
	}
	if container && (incident.ResponseDecision == nil || incident.ResponseDecision.Source != "ssh-podman" || incident.ResponseDecision.Need != "required" || incident.ResponseDecision.ServiceState != "exited" || time.Since(incident.ResponseDecision.CheckedAt) > 3*time.Minute || time.Until(incident.ResponseDecision.CheckedAt) > 5*time.Second) {
		return fmt.Errorf("최신 SSH 컨테이너 오류 종료 근거가 필요합니다")
	}
	if managed && (time.Since(incident.ResponseDecision.CheckedAt) > 3*time.Minute || incident.ResponseDecision.ServiceState != "restart-loop") {
		return fmt.Errorf("최신 SSH 중복 재시작 루프 근거가 필요합니다")
	}
	inventory, err := c.runbooks.inventoryFor(incident)
	if err != nil {
		return err
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	if incident.AutoApprovedFingerprint != fingerprint || incident.AutoApprovedAt == nil || incident.AutoApprovedBy == "" || time.Since(*incident.AutoApprovedAt) > 30*time.Minute {
		return fmt.Errorf("이 Playbook에 대한 30분 이내의 관리자 자동 실행 승인이 필요합니다")
	}
	for _, run := range incident.RunbookRuns {
		if run.Runbook == autoRepairRunbookID && run.Mode == "execute" {
			return fmt.Errorf("이 Incident의 자동 실행은 이미 한 번 시도했습니다")
		}
	}
	return nil
}

func (c *conversationCoordinator) round(ctx context.Context, trigger string, inspections []core.NodeInspection) {
	if c.sweep != nil {
		if trigger == "scheduled" {
			p := c.automation.get()
			if p.Enabled && !p.Paused && p.policyAuthorized() {
				// 겹친 주기는 기존 심사에 맡긴다. 이전 심사로 실행하지 않는다.
				_ = c.startReview("all", append([]core.NodeInspection(nil), inspections...), true)
				return
			}
		}
		defer c.startSweep("all", append([]core.NodeInspection(nil), inspections...))
	} else {
		c.prepareRecovery(ctx, inspections)
	}
	c.coordinate(ctx, trigger, inspections)
}

func (c *conversationCoordinator) coordinate(ctx context.Context, trigger string, inspections []core.NodeInspection) {
	if c.automation != nil && c.automation.get().Burst && c.automation.get().Enabled && !c.automation.get().Paused && c.automation.get().Mode != "observe" {
		c.burstRound(ctx, trigger, inspections)
		return
	}
	finishCoordination := c.activities.begin("autopilot", "evidence", "감시 결과·검사·조치·감사 의견과 자동 실행 정책 조율", c.activityTargets(inspections, ""))
	defer finishCoordination(nil)
	roundID := fmt.Sprintf("round-%d", time.Now().UnixNano())
	counts := map[string]int{}
	for _, item := range inspections {
		counts[item.Status]++
	}
	mode := "규칙 기반"
	for _, item := range inspections {
		if item.AIUsed {
			mode = "이전 Local LLM 분석 참고"
			break
		}
	}
	observerText := fmt.Sprintf("등록 노드 %d대 점검 결과 장애 %d대, 주의 %d대, 정상 %d대, 근거 부족 %d대입니다. 분석: %s.", len(inspections), counts["critical"], counts["warning"], counts["normal"], counts["unknown"], mode)
	candidate, plan := c.repairCandidate(inspections)
	say := func(role, host, incidentID, message string) {
		finish := c.activities.begin(role, "evidence", "규칙 기반 노드 근거·대응 조건 검토", c.activityTargets(inspections, host))
		c.say(roundID, role, host, incidentID, message)
		finish(nil)
	}
	if candidate.ID == "" {
		if trigger != "scheduled" || (len(inspections) > 0 && (c.sweep == nil || counts["critical"]+counts["warning"] > 0)) {
			c.discuss(ctx, roundID, inspections, candidate, plan, fmt.Errorf("복구 대상 Incident 없음"))
		}
		say("observer", "", "", observerText)
		say("proposer", "", "", "검사 에이전트의 상태 요약을 확인했습니다. 현재 근거로 제안할 수 있는 서비스 복구안은 없습니다.")
		say("auditor", "", "", "조치 에이전트의 판단에 동의합니다. 승인할 복구안이 없어 서버 변경은 진행하지 않습니다.")
		return
	}
	c.executeCandidate(ctx, roundID, inspections, candidate, plan, observerText)
}

func (c *conversationCoordinator) executeCandidate(ctx context.Context, roundID string, inspections []core.NodeInspection, candidate core.Incident, plan remediationPlan, observerText string) {
	say := func(role, host, incidentID, message string) { c.say(roundID, role, host, incidentID, message) }
	auditErr := c.audit(candidate, plan, inspections)
	coordination := "정책·승인 조건 확인 중 · 실행 에이전트 전달 대기"
	if auditErr != nil {
		coordination = "자동 실행 보류 · " + auditErr.Error()
	}
	c.sayWithSource(roundID, "autopilot", candidate.Host, candidate.ID, coordination, "coordination", "")
	discussing := c.discuss(ctx, roundID, inspections, candidate, plan, auditErr)
	if auditErr == nil && discussing && c.awaitScheduledAdvice(candidate, inspections) {
		c.sayWithSource(roundID, "autopilot", candidate.Host, candidate.ID, "Local LLM 의견 수렴 중 · 다음 정기 점검에서 SSH 상태와 실행 조건을 다시 확인합니다.", "coordination", "")
		return
	}
	prioritizeRepair := (c.automation.get().prioritize() || c.automation.get().Mode == "autonomous") && auditErr == nil
	if prioritizeRepair {
		c.sayWithSource(roundID, "autopilot", candidate.Host, candidate.ID, "장애 복구 우선 · 승인과 SSH 근거를 확인했습니다. 사전 점검과 실행 후 검증을 진행합니다.", "coordination", "")
	}
	say("observer", "", "", observerText)
	proposal := fmt.Sprintf("검사 에이전트의 장애 판단에 동의합니다. %s의 %s에 사전 점검·재시작·active 검증 Playbook을 제안합니다. %s", candidate.Host, candidate.Unit, plan.RepairReason)
	if plan.Kind == "managed-duplicate-retire" {
		proposal = candidate.Host + "의 중복 모니터링 재시작 루프 정리를 제안합니다. " + plan.RepairReason
	}
	if plan.Kind == "container-start-review" {
		proposal = candidate.Host + "에서 오류 종료된 동일 컨테이너의 시작·running 검증을 제안합니다. " + plan.Reason
	}
	say("proposer", candidate.Host, candidate.ID, proposal)
	if auditErr != nil {
		say("auditor", candidate.Host, candidate.ID, "조치 에이전트의 절차 제안은 검토할 수 있지만, 지금 자동 실행하는 데는 반대합니다. 이유: "+auditErr.Error())
	} else {
		say("auditor", candidate.Host, candidate.ID, "조치 에이전트의 제안에 동의합니다. 등록 노드, 최신 근거, 담당자 승인과 관리자 Playbook 승인을 확인했으므로 사전 점검을 허용합니다.")
	}
	if auditErr != nil {
		return
	}
	if c.autopilot != nil {
		var finish func()
		var err error
		ctx, finish, err = c.autopilot.begin(ctx, candidate.Host, c.automation)
		if err != nil {
			say("auditor", candidate.Host, candidate.ID, err.Error())
			return
		}
		defer finish()
	}
	address, credential, err := liveDemoTarget(c.store, c.runbooks.credentials, candidate.Host)
	if err != nil {
		say("auditor", candidate.Host, candidate.ID, "복구 대상 확인 실패: "+err.Error())
		return
	}
	if c.autopilot != nil {
		c.autopilot.stage(candidate.Host, candidate.Unit, candidate.ID, "노드 작업 잠금 확인")
	}
	ctx, release, err := c.store.HoldNodeWork(ctx, candidate.Host, fmt.Sprintf("%s:%d", address, credential.port()), "autopilot-recovery", 90*time.Second)
	if err != nil {
		say("auditor", candidate.Host, candidate.ID, "노드 작업 대기 중단: "+err.Error())
		return
	}
	defer release()
	inventory, err := c.runbooks.inventoryFor(candidate)
	if err != nil {
		say("auditor", candidate.Host, candidate.ID, "inventory 확인 실패: "+err.Error())
		return
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	policy := func(current core.Incident) error { return c.audit(current, plan, inspections) }
	pendingTask, saveTaskErr := c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: candidate.ID, Engine: "ansible", Host: candidate.Host, Unit: candidate.Unit, Code: plan.RepairPlaybook, Fingerprint: fingerprint, Executable: true, Reason: "오토파일럿 정책으로 생성·실행한 복구 작업"})
	if saveTaskErr != nil {
		say("auditor", candidate.Host, candidate.ID, "실행 작업 저장 실패: "+saveTaskErr.Error())
		return
	}
	if pendingTask.Activity == "interrupted" {
		say("auditor", candidate.Host, candidate.ID, "이전 작업이 중단되어 원격 상태 재확인이 필요합니다. 자동 재실행하지 않습니다.")
		return
	}
	if e := c.store.SetTaskActivity(pendingTask.ID, "checking"); e != nil {
		say("auditor", candidate.Host, candidate.ID, "작업 상태 저장 실패: "+e.Error())
		return
	}
	defer func() {
		state := "idle"
		if ctx.Err() != nil {
			state = "interrupted"
			_ = c.runbooks.taskEvent(pendingTask, "verify", "취소·시간초과 후 원격 상태 재확인 필요 · 원격 프로세스 종료는 미확인")
		}
		_ = c.store.SetTaskActivity(pendingTask.ID, state)
	}()

	if c.autopilot != nil {
		c.autopilot.stage(candidate.Host, candidate.Unit, candidate.ID, "실행 전 점검")
	}
	check, err := c.runbooks.runWithPlaybookPolicy(ctx, candidate, "check", []byte(plan.RepairPlaybook), autoRepairRunbookID, fingerprint, policy)
	if err != nil || check.ExitCode != 0 {
		if err != nil {
			say("auditor", candidate.Host, candidate.ID, "Ansible 점검 실패: "+err.Error())
		} else {
			say("auditor", candidate.Host, candidate.ID, fmt.Sprintf("Ansible 점검 종료 코드 %d. 실행을 중단했습니다.", check.ExitCode))
		}
		return
	}
	say("proposer", candidate.Host, candidate.ID, "생성 Playbook의 호스트·문법·check mode 점검을 통과했습니다. 승인된 파일을 한 번 실행합니다.")
	current, ok := c.store.Get(candidate.ID)
	if !ok {
		return
	}
	if c.autopilot != nil {
		c.autopilot.stage(candidate.Host, candidate.Unit, candidate.ID, "복구 실행·대상 검증")
	}
	if e := c.store.SetTaskActivity(pendingTask.ID, "executing"); e != nil {
		say("auditor", candidate.Host, candidate.ID, "작업 상태 저장 실패: "+e.Error())
		return
	}
	execStart := time.Now()
	c.hand(candidate.ID, "auditor", "executor", "start", "승인 및 사전 검사 통과 · 실행 요청", time.Time{})
	run, err := c.runbooks.runWithPlaybookPolicy(ctx, current, "execute", []byte(plan.RepairPlaybook), autoRepairRunbookID, fingerprint, policy)
	if err != nil {
		c.hand(candidate.ID, "executor", "investigator", "failed", "실행 오류 · 원인 재검토", execStart)
		say("auditor", candidate.Host, candidate.ID, "자동 실행 실패: "+err.Error())
		return
	}
	if run.ExitCode != 0 {
		c.hand(candidate.ID, "executor", "investigator", "failed", "비정상 종료 · 원인 재검토", execStart)
		say("auditor", candidate.Host, candidate.ID, fmt.Sprintf("자동 실행 종료 코드 %d. 원격 상태를 확인해야 합니다.", run.ExitCode))
		return
	}
	if plan.Kind == "managed-duplicate-retire" {
		c.sayWithSource(roundID, "auditor", candidate.Host, candidate.ID, "중복 컨테이너 정지·재시작 해제와 정상 대체 스택 검증을 통과했습니다. CPU 정상화와 장애 완료는 후속 두 감시 주기에서 확인합니다.", "verification", "")
		return
	}
	if c.automation.get().policyAuthorized() {
		if c.autopilot != nil {
			c.autopilot.stage(candidate.Host, candidate.Unit, candidate.ID, "복구 확인 · SSH 상태 재확인")
		}
		latest, _ := c.store.Get(candidate.ID)
		planTask, saveErr := c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: candidate.ID, Engine: "ansible", Host: candidate.Host, Unit: candidate.Unit, Code: plan.RepairPlaybook, Fingerprint: fingerprint, Executable: true, Reason: "오토파일럿 정책으로 생성·실행한 복구 작업"})
		if saveErr == nil {
			planTask.Runs = latest.RunbookRuns
			_ = c.store.SetTaskActivity(planTask.ID, "verifying")
			c.hand(candidate.ID, "executor", "verifier", "ready", "실행 성공 · SSH 재검증 요청", execStart)
			verified := c.activities.begin("verifier", "ssh", "실행 후 정상 복귀 확인", nil)
			verification, verifyErr := c.runbooks.verifyTask(ctx, planTask)
			verified(verifyErr)
			if verifyErr == nil && verification.Recovered {
				c.confirmCrew(candidate.ID)
				say("observer", candidate.Host, candidate.ID, "SSH 서비스 상태 재확인과 journal 수집을 통과했습니다. 복구 확인 완료로 기록했습니다.")
			} else {
				c.hand(candidate.ID, "verifier", "investigator", "failed", "복구 확인 실패 · 종결 보류", execStart)
				say("auditor", candidate.Host, candidate.ID, "명령 실행은 성공했지만 복구 확인에 실패했습니다. 실제 노드 상태를 확인하세요.")
			}
		}
		if saveErr != nil {
			say("auditor", candidate.Host, candidate.ID, "실행 성공 · 검증 작업 저장 실패: "+saveErr.Error())
		}
	} else {
		say("observer", candidate.Host, candidate.ID, "Playbook의 systemctl is-active 검증이 통과했습니다. Incident 해결 확정은 담당자 피드백으로 기록하세요.")
	}
	say("auditor", candidate.Host, candidate.ID, "자동 실행 1회 완료. 같은 Incident의 반복 실행을 차단했습니다.")
}

// A blocked or already attempted incident must not starve eligible work.
// This selection reads local evidence only; execution rechecks the audit.
func (c *conversationCoordinator) repairCandidate(inspections []core.NodeInspection, excluded ...map[string]bool) (core.Incident, remediationPlan) {
	var candidate core.Incident
	var plan remediationPlan
	bestScore := -1
	for _, incident := range c.store.List() {
		if c.sweep.guard(incident) != "" || (len(excluded) > 0 && excluded[0][incident.Host]) {
			continue
		}
		if (incident.Status != "analyzed" && incident.Status != "approved") || (!inspectUnitPattern.MatchString(incident.Unit) && !(c.runbooks.extendedEnabled() && containerID(incident.Unit) != "")) {
			continue
		}
		generated, err := remediationFor(incident, c.runbooks)
		if err != nil || (generated.Kind != "service-restart-review" && generated.Kind != "container-start-review") {
			continue
		}
		score := 0
		if incident.Status == "approved" {
			score++
		}
		if incident.AutoApprovedFingerprint != "" {
			score += 2
		}
		if !incident.Demo && !strings.HasPrefix(incident.Host, "demo-") {
			score += 10
		}
		if c.audit(incident, generated, inspections) == nil {
			score += 100
		}
		if c.automation.get().prioritize() {
			score += repairSeverity(incident)
		}
		if score > bestScore || (c.automation.get().prioritize() && score == bestScore && incident.FirstSeen.Before(candidate.FirstSeen)) {
			candidate, plan, bestScore = incident, generated, score
		}
	}
	return candidate, plan
}

// Severity only orders work; it never satisfies execution or approval gates.
func repairSeverity(i core.Incident) int {
	priority := 0
	for _, e := range i.Evidence {
		switch strings.ToLower(e.Severity) {
		case "critical", "fatal", "emerg", "alert":
			if priority < 30 {
				priority = 30
			}
		case "error":
			if priority < 20 {
				priority = 20
			}
		case "warning", "warn":
			if priority < 10 {
				priority = 10
			}
		}
	}
	return priority
}

// Each burst is bounded to two independent nodes; shared address queues still serialize aliases.
func (c *conversationCoordinator) burstRound(ctx context.Context, trigger string, inspections []core.NodeInspection) {
	var wg sync.WaitGroup
	excluded := map[string]bool{}
	for n := 0; n < 2; n++ {
		candidate, plan := c.repairCandidate(inspections, excluded)
		if candidate.ID == "" || c.audit(candidate, plan, inspections) != nil {
			break
		}
		excluded[candidate.Host] = true
		wg.Add(1)
		go func(i core.Incident, p remediationPlan) {
			defer wg.Done()
			roundID := fmt.Sprintf("burst-%d-%s", time.Now().UnixNano(), i.ID)
			c.sayWithSource(roundID, "autopilot", i.Host, i.ID, "0% 목표로 자동 운행중 · 집중 복구 · 정책·감사 조건을 통과한 장애 처리", "coordination", "")
			c.executeCandidate(ctx, roundID, inspections, i, p, "집중 복구: 실제 상태가 확인된 노드의 장애를 심각도순으로 처리합니다.")
		}(candidate, plan)
	}
	wg.Wait()
	if len(excluded) == 0 {
		c.sayWithSource("burst-idle", "autopilot", "", "", "집중 복구 대기 · 실행 조건을 통과한 장애 없음 · 미확인·보류 상태는 별도 확인", "coordination", "")
	}
}
