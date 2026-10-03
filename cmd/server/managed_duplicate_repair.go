package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"time"
)

//go:embed managed_duplicate_repair.py
var managedDuplicateScript string

func managedDuplicateIncident(i core.Incident) bool {
	return i.Key == i.Host+"|monitoring" && i.ResponseDecision != nil && i.ResponseDecision.Source == "ssh-procfs" && i.ResponseDecision.Need == "required" && i.ResponseDecision.Runbook == "managed-duplicate-retire"
}

func managedDuplicatePlan(i core.Incident, s *runbookService) remediationPlan {
	// Base64 keeps Python's quotes and Jinja-like characters out of Ansible templating.
	python := "import base64;exec(base64.b64decode(" + fmt.Sprintf("%q", base64.StdEncoding.EncodeToString([]byte(managedDuplicateScript))) + "))"
	playbook := fmt.Sprintf("---\n- name: Retire verified duplicate monitoring restart loops\n  hosts: %s\n  gather_facts: false\n  become: true\n  tasks:\n    - name: Confirm current ownership and healthy replacements\n      ansible.builtin.command:\n        argv: [python3, -c, %s, check]\n      changed_when: false\n      check_mode: false\n    - name: Retire duplicates and verify replacements\n      ansible.builtin.command:\n        argv: [python3, -c, %s, execute]\n      when: not ansible_check_mode\n", yamlString(i.Host), yamlString(python), yamlString(python))
	return remediationPlan{Kind: "managed-duplicate-retire", Target: i.Host, Signal: "cpu", Reason: i.ResponseDecision.Reason, RepairReason: "정상 관리형 대체 컨테이너를 재확인하고 도구가 만든 중복 재시작 루프만 정지·재시작 해제합니다. 볼륨과 컨테이너는 보존합니다. CPU 정상화는 후속 감시로 확인합니다.", RepairPlaybook: playbook, RepairShellScript: "#!/bin/sh\nset -eu\nsudo -n python3 -c '" + python + "' execute\n", ExecutionEnabled: s.execution}
}

func (c *conversationCoordinator) prepareManagedDuplicateRecovery(ctx context.Context, p automationConfig, i core.Incident, checks []core.NodeInspection) {
	if !c.runbooks.extendedEnabled() {
		return
	}
	for _, run := range i.RunbookRuns {
		if run.Mode == "execute" {
			return
		}
	}
	high := false
	for _, check := range checks {
		if check.Host == i.Host && time.Since(check.At) <= 3*time.Minute && check.Metrics["cpu_percent"] >= 90 {
			high = true
		}
	}
	if !high {
		return
	}
	finish := c.activities.begin("observer", "ssh", "CPU 과부하 · 관리형 중복 컨테이너 재시작 루프 검사", c.activities.targets([]string{i.Host}))
	python := "import base64;exec(base64.b64decode(" + fmt.Sprintf("%q", base64.StdEncoding.EncodeToString([]byte(managedDuplicateScript))) + "))"
	output, err := c.runbooks.remoteTask(ctx, core.GeneratedTask{Host: i.Host}, "sudo", "-n", "python3", "-c", "'"+python+"'", "check")
	finish(err)
	var result struct {
		Duplicates []struct {
			Name     string `json:"name"`
			Restarts int    `json:"restarts"`
		} `json:"duplicates"`
	}
	if err != nil || json.Unmarshal(output, &result) != nil || len(result.Duplicates) == 0 {
		return
	}
	address, _, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
	if err != nil {
		return
	}
	d := core.ResponseDecision{Need: "required", Runbook: "managed-duplicate-retire", Source: "ssh-procfs", Address: address, CheckedAt: time.Now().UTC(), EvidenceCount: len(i.Evidence), Reason: fmt.Sprintf("SSH 확인: 정상 관리형 대체 스택 존재 · 중복 컨테이너 %d개가 10회 이상 재시작했고 2초간 재시작 횟수 증가를 확인했습니다.", len(result.Duplicates)), NextAction: "중복 정지·재시작 해제 후 CPU와 수집 상태를 후속 감시로 검증", ServiceState: "restart-loop"}
	if c.store.RecordObservedDiagnosis(i.ID, d) != nil {
		return
	}
	i, _ = c.store.Get(i.ID)
	plan := managedDuplicatePlan(i, c.runbooks)
	inventory, err := c.runbooks.inventoryFor(i)
	if err != nil {
		return
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	if _, err = c.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: i.ID, Engine: "ansible", Host: i.Host, Code: plan.RepairPlaybook, Fingerprint: fingerprint, Executable: true, Reason: plan.RepairReason}); err != nil {
		return
	}
	round := "duplicate-" + i.ID
	c.sayWithSource(round, "proposer", i.Host, i.ID, d.Reason+" 복구 런북을 생성 작업에 저장했습니다.", "ssh-procfs", "")
	if p.Mode == "observe" || (p.Mode != "autonomous" && (i.Status != "approved" || i.AutopilotApproved)) {
		return
	}
	current := c.automation.get()
	if current.PolicyVersion != p.PolicyVersion || !current.Enabled || current.Paused {
		return
	}
	if c.store.ApproveAutopilotPolicy(i.ID, fingerprint, p.PolicyVersion, p.PolicyApprovedBy, p.Mode == "autonomous") != nil {
		return
	}
	i, _ = c.store.Get(i.ID)
	c.executeCandidate(ctx, round, checks, i, plan, "CPU 과부하와 관리형 중복 재시작 루프를 실제 SSH로 확인했습니다.")
}
