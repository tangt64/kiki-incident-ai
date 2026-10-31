package main

import (
	"context"
	_ "embed"
	"kiki-incident-ai/internal/core"
	"strings"
	"time"
)

//go:embed monitoring_apply.py
var managedMonitoringApply string

func failureClass(output []byte, err error) string {
	if err == nil {
		return "none"
	}
	message := strings.ToLower(string(output) + " " + err.Error())
	for _, word := range []string{"permission denied", "authentication failed", "host key verification", "password is required", "incorrect sudo password", "unmanaged port conflict"} {
		if strings.Contains(message, word) {
			return "manual"
		}
	}
	for _, word := range []string{"syntax error", "syntax-check", "could not find", "no such file or directory", "unable to change directory", "reviewed rule missing"} {
		if strings.Contains(message, word) {
			return "artifact"
		}
	}
	for _, word := range []string{"connection reset", "temporary failure", "connection timed out", "connection refused", "readiness timeout", "unexpected eof"} {
		if strings.Contains(message, word) {
			return "transient"
		}
	}
	return "manual"
}

// A single correction is followed by a new check before any retry. Target and approval stay fixed.
func automaticExecution(ctx context.Context, mode string, invoke func(string) ([]byte, error), repair func(string) (string, error)) ([]byte, error, []core.AutomaticRepairStep) {
	output, err := invoke(mode)
	steps := []core.AutomaticRepairStep{{At: time.Now().UTC(), Stage: mode, Classification: failureClass(output, err), Action: "최초 실행·오류 검사", Success: err == nil}}
	if err == nil {
		return output, nil, steps
	}
	class := failureClass(output, err)
	if class == "manual" || ctx.Err() != nil {
		steps = append(steps, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "stopped", Classification: class, Action: "자동 변경 중단 · 인증·권한·미확인 오류의 원인 확인 필요"})
		return output, err, steps
	}
	action, repairErr := repair(class)
	steps = append(steps, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "repair", Classification: class, Action: action, Success: repairErr == nil})
	if repairErr != nil {
		return output, repairErr, steps
	}
	checked, checkErr := invoke("check")
	output = append(output, append([]byte("\n[자동 수정 후 재점검]\n"), checked...)...)
	steps = append(steps, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "recheck", Action: "수정 후 동일 대상 재검증", Success: checkErr == nil})
	if checkErr != nil {
		return output, checkErr, steps
	}
	if mode == "check" {
		return output, nil, steps
	}
	retried, retryErr := invoke(mode)
	output = append(output, append([]byte("\n[자동 재실행 · 1회]\n"), retried...)...)
	steps = append(steps, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "retry", Classification: failureClass(retried, retryErr), Action: "재점검 통과 후 동일 대상 한 번 재실행", Success: retryErr == nil})
	return output, retryErr, steps
}

func automaticRepairSummary(steps []core.AutomaticRepairStep) string {
	var result strings.Builder
	result.WriteString("\n[자동 오류 검사·수정 기록]\n")
	for _, step := range steps {
		state := "실패/중단"
		if step.Success {
			state = "통과"
		}
		result.WriteString(step.Action + " · " + state + "\n")
	}
	return result.String()
}

func observabilityPlaybook(files map[string]string) string {
	playbook := "- hosts: observability\n  become: true\n  tasks:\n    - name: Install Podman and compose provider\n      ansible.builtin.package:\n        name: [podman, podman-compose, python3]\n        state: present\n    - name: Create stack directory\n      ansible.builtin.file:\n        path: /opt/kiki-observability\n        state: directory\n        mode: '0755'\n    - name: Copy reviewed configuration files\n      ansible.builtin.copy:\n        src: '{{ item }}'\n        dest: '/opt/kiki-observability/{{ item }}'\n        mode: '0644'\n      loop:\n"
	for _, name := range []string{"compose.yml", "prometheus.yml", "alerts.yml", "loki.yml", "alloy.alloy", "monitoring.json", "apply.py"} {
		if _, ok := files[name]; ok {
			playbook += "        - " + name + "\n"
		}
	}
	return playbook + "    - name: Apply and verify managed stack\n      ansible.builtin.command: python3 /opt/kiki-observability/apply.py\n      when: not ansible_check_mode\n      register: monitoring_apply\n    - name: Show applied changes\n      ansible.builtin.debug:\n        var: monitoring_apply.stdout_lines\n      when: not ansible_check_mode\n"
}
