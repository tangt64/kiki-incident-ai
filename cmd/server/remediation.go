package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"kiki-incident-ai/internal/core"
)

var inspectUnitPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)
var missingKeyPattern = regexp.MustCompile(`(?i)failed to read key from file ['"]([^'"\s]+)['"].*no such file or directory`)

type remediationPlan struct {
	Kind               string `json:"kind"`
	Signal             string `json:"signal"`
	Target             string `json:"target"`
	Unit               string `json:"unit"`
	Reason             string `json:"reason"`
	Playbook           string `json:"playbook"`
	ShellScript        string `json:"shell_script"`
	RepairPlaybook     string `json:"repair_playbook,omitempty"`
	RepairShellScript  string `json:"repair_shell_script,omitempty"`
	RepairReason       string `json:"repair_reason,omitempty"`
	RepairFingerprint  string `json:"repair_fingerprint,omitempty"`
	AutoExecutionReady bool   `json:"auto_execution_ready,omitempty"`
	AutoBlockReason    string `json:"auto_block_reason,omitempty"`
	Executable         bool   `json:"executable"`
	ExecutionEnabled   bool   `json:"execution_enabled"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	ExecutionVia       string `json:"execution_via,omitempty"`
}

func yamlString(value string) string {
	b, _ := json.Marshal(value)
	return string(b)
}

func incidentSignal(incident core.Incident) string {
	evidence := ""
	for _, item := range incident.Evidence {
		evidence += " " + strings.ToLower(item.Message)
	}
	switch {
	case incident.Unit == "" && (strings.Contains(evidence, "cpu_percent") || strings.Contains(evidence, "cpu 과부하")):
		return "cpu"
	case strings.Contains(evidence, "out of memory") || strings.Contains(evidence, "oom") || strings.Contains(evidence, "메모리"):
		return "memory"
	case strings.Contains(evidence, "no space left") || strings.Contains(evidence, "disk full") || strings.Contains(evidence, "디스크"):
		return "disk"
	case strings.Contains(evidence, "connection refused") || strings.Contains(evidence, "timeout") || strings.Contains(evidence, "연결 실패"):
		return "network"
	case strings.Contains(evidence, "failed") || strings.Contains(evidence, "failure") || strings.Contains(evidence, "exit") || strings.Contains(evidence, "실패"):
		return "service-failed"
	default:
		return "unknown"
	}
}

func missingKeyPath(incident core.Incident) string {
	for _, item := range incident.Evidence {
		if match := missingKeyPattern.FindStringSubmatch(item.Message); len(match) == 2 && strings.HasPrefix(match[1], "/") && !strings.ContainsAny(match[1], "\n\r'\"`$\\") {
			return match[1]
		}
	}
	return ""
}

func remediationFor(incident core.Incident, service *runbookService) (remediationPlan, error) {
	if incident.Environment == "validation" || core.IsContainerTask(incident) {
		return remediationPlan{}, fmt.Errorf("컨테이너 작업 원인 조사 필요")
	}
	if core.IsLatency(incident) {
		return remediationPlan{}, fmt.Errorf("HTTP 지연 분석 대상 · 서비스 복구 금지")
	}
	if incident.Resource != nil {
		return remediationPlan{}, fmt.Errorf("자원 수명주기 감사 대상 · SSH 복구 금지")
	}
	if incident.ClusterProvider != "" {
		return remediationPlan{}, fmt.Errorf("클러스터 Incident는 API 읽기 전용 진단을 지원합니다")
	}
	if incident.Status != "analyzed" && incident.Status != "approved" {
		return remediationPlan{}, fmt.Errorf("먼저 Incident를 진단해야 합니다")
	}
	if !inspectUnitPattern.MatchString(incident.Unit) {
		if managedDuplicateIncident(incident) {
			return managedDuplicatePlan(incident, service), nil
		}
		return extendedRemediation(incident, service)
	}
	unit := incident.Unit
	plan := remediationPlan{Target: incident.Host, Unit: unit, Signal: incidentSignal(incident)}
	noRepair := incident.ResponseDecision != nil && incident.ResponseDecision.Need == "unnecessary" && !incident.Demo
	if !noRepair && (service.eligible(incident) == nil || isLiveDemoTrainingIncident(incident)) && plan.Signal == "service-failed" {
		plan.Kind = "training-reset-failed"
		plan.Reason = "시연용 서비스 실패 상태를 확인하고 reset-failed로 정리합니다. 서비스 재시작은 하지 않습니다."
		plan.Executable = true
		plan.ExecutionEnabled = service.execution
		plan.ExecutionVia = "생성된 Playbook을 점검하고 승인 후 Ansible Core로 실행"
		plan.Playbook = fmt.Sprintf("---\n- name: Clear selected KIKI training fault\n  hosts: %s\n  gather_facts: false\n  vars:\n    demo_unit: %s\n  tasks:\n    - name: Verify training unit\n      ansible.builtin.assert:\n        that:\n          - demo_unit is match('^kiki-demo-fault-(kubelet|containerd|network|firewall|agent)\\.service$')\n    - name: Read failed state\n      ansible.builtin.command:\n        argv: [systemctl, is-failed, '{{ demo_unit }}']\n      changed_when: false\n      failed_when: false\n      check_mode: false\n    - name: Clear failed state\n      ansible.builtin.command:\n        argv: [systemctl, reset-failed, '{{ demo_unit }}']\n      become: true\n      when: not ansible_check_mode\n", yamlString(incident.Host), yamlString(unit))
		plan.Playbook += "    - name: Read state after clearing\n      ansible.builtin.command:\n        argv: [systemctl, is-failed, '{{ demo_unit }}']\n      register: state_after\n      changed_when: false\n      failed_when: false\n      check_mode: false\n      when: not ansible_check_mode\n    - name: Confirm failure is cleared\n      ansible.builtin.assert:\n        that:\n          - state_after.stdout != 'failed'\n      when: not ansible_check_mode\n"
		plan.ShellScript = fmt.Sprintf("#!/bin/sh\nset -eu\nunit='%s'\ncase \"$unit\" in kiki-demo-fault-kubelet.service|kiki-demo-fault-containerd.service|kiki-demo-fault-network.service|kiki-demo-fault-firewall.service|kiki-demo-fault-agent.service) ;; *) exit 2 ;; esac\nsystemctl is-failed \"$unit\" || true\n# 승인된 시험 환경에서만 다음 명령을 수동 실행합니다.\nsudo systemctl reset-failed \"$unit\"\nsystemctl is-failed \"$unit\" || true\n", unit)
		return plan, nil
	}
	plan.Kind = "inspect-only"
	plan.Reason = "이 장애에 검증된 자동 복구 절차가 없습니다. 상태와 최근 journal을 수집합니다."
	plan.Playbook = fmt.Sprintf("---\n- name: Inspect incident service\n  hosts: %s\n  gather_facts: false\n  tasks:\n    - name: Read service status\n      ansible.builtin.command:\n        argv: [systemctl, status, '--no-pager', %s]\n      changed_when: false\n      failed_when: false\n      check_mode: false\n    - name: Read recent journal\n      ansible.builtin.command:\n        argv: [journalctl, -u, %s, -n, '50', '--no-pager']\n      changed_when: false\n      failed_when: false\n      check_mode: false\n", yamlString(incident.Host), yamlString(unit), yamlString(unit))
	plan.ShellScript = fmt.Sprintf("#!/bin/sh\nset -eu\nunit='%s'\nsystemctl status --no-pager \"$unit\" || true\njournalctl -u \"$unit\" -n 50 --no-pager || true\n", unit)
	if mixedService(incident) {
		d := incident.ResponseDecision
		if noRepair || service.mixedEndpoint(incident) == "" || d == nil || d.Source != "ssh-systemd" || d.ServiceState != "failed" || d.Need != "required" {
			plan.Reason = mixedHold
			return plan, nil
		}
		plan.Signal = "service-failed"
	}
	if noRepair {
		plan.Reason = incident.ResponseDecision.Reason
		return plan, nil
	}
	if barrier := restartBarrier(incident); barrier != "" && plan.Signal == "service-failed" {
		plan.Reason = barrier
		return plan, nil
	}
	switch plan.Signal {
	case "memory":
		plan.Reason = "메모리 부족 신호가 있습니다. 서비스 상태·journal과 메모리 사용량을 확인합니다."
		plan.Playbook += "    - name: Read memory usage\n      ansible.builtin.command: [free, -m]\n      changed_when: false\n      check_mode: false\n"
		plan.ShellScript += "free -m\n"
	case "disk":
		plan.Reason = "디스크 공간 부족 신호가 있습니다. 서비스 상태·journal과 파일시스템 사용량을 확인합니다."
		plan.Playbook += "    - name: Read filesystem usage\n      ansible.builtin.command: [df, -h]\n      changed_when: false\n      check_mode: false\n"
		plan.ShellScript += "df -h\n"
	case "network":
		plan.Reason = "연결 오류 신호가 있습니다. 서비스 상태·journal과 소켓 상태를 확인합니다."
		plan.Playbook += "    - name: Read listening sockets\n      ansible.builtin.command: [ss, -tln]\n      changed_when: false\n      check_mode: false\n"
		plan.ShellScript += "ss -tln\n"
	case "service-failed":
		plan.Kind = "service-restart-review"
		plan.Reason = "서비스 상태와 journal을 확인하고, 별도의 수동 복구안을 생성합니다."
		plan.RepairReason = "서비스 실패 근거가 있습니다. 설정·의존성을 확인한 뒤 재시작하고 active 상태를 검증합니다. 생성된 복구안은 검토용이며 자동 실행하지 않습니다."
		prerequisite := ""
		shellPrerequisite := ""
		if keyPath := missingKeyPath(incident); keyPath != "" {
			plan.RepairReason = fmt.Sprintf("필수 키 파일 %s가 없다는 근거가 있습니다. 올바른 인증서·키를 먼저 배치하거나 서비스 설정의 경로를 수정해야 합니다. 재시작만으로는 해결되지 않습니다.", keyPath)
			if unit == "systemd-journal-remote.service" {
				plan.RepairReason += " gatewayd 수집만 사용할 경우 journal-remote 수신 서비스 자체가 필요한지도 먼저 확인하세요."
			}
			prerequisite = fmt.Sprintf("    - name: Confirm required key exists\n      ansible.builtin.stat:\n        path: %s\n      register: required_key\n    - name: Stop until the key is provisioned\n      ansible.builtin.assert:\n        that:\n          - required_key.stat.exists\n          - required_key.stat.isreg\n        fail_msg: 'Required key is missing; provision it before restarting the service.'\n", yamlString(keyPath))
			shellPrerequisite = fmt.Sprintf("key_path='%s'\nif [ ! -f \"$key_path\" ]; then echo \"필수 키 파일이 없습니다: $key_path\" >&2; exit 2; fi\n", keyPath)
		}
		plan.RepairPlaybook = fmt.Sprintf("---\n- name: Repair selected systemd service\n  hosts: %s\n  gather_facts: false\n  vars:\n    incident_unit: %s\n  tasks:\n    - name: Read current service state\n      ansible.builtin.command:\n        argv: [systemctl, show, '--property=ActiveState', '{{ incident_unit }}']\n      changed_when: false\n      check_mode: false\n%s    - name: Restart service after operator review\n      ansible.builtin.systemd_service:\n        name: '{{ incident_unit }}'\n        state: restarted\n      become: true\n    - name: Read service state after restart\n      ansible.builtin.command:\n        argv: [systemctl, is-active, '{{ incident_unit }}']\n      register: repaired_state\n      changed_when: false\n      failed_when: false\n      check_mode: false\n      when: not ansible_check_mode\n    - name: Read completion properties\n      ansible.builtin.command:\n        argv: [systemctl, show, '{{ incident_unit }}', '--property=Type,Result,ActiveState,LoadState,ExecMainStatus,ExecMainStartTimestampMonotonic']\n      register: completion\n      changed_when: false\n      when: not ansible_check_mode\n    - name: Confirm service is active or oneshot completed\n      ansible.builtin.assert:\n        that:\n          - repaired_state.stdout == 'active' or ('Type=oneshot' in completion.stdout_lines and 'Result=success' in completion.stdout_lines and 'ActiveState=inactive' in completion.stdout_lines and 'LoadState=loaded' in completion.stdout_lines and 'ExecMainStatus=0' in completion.stdout_lines and (completion.stdout_lines | select('match', '^ExecMainStartTimestampMonotonic=[1-9][0-9]*$') | list | length > 0))\n      when: not ansible_check_mode\n", yamlString(incident.Host), yamlString(unit), prerequisite)
		plan.RepairShellScript = fmt.Sprintf("#!/bin/sh\nset -eu\nunit='%s'\n%s# 운영자가 장애 원인과 변경 영향을 검토한 뒤 실행합니다.\nsystemctl status --no-pager \"$unit\" || true\nsudo systemctl restart \"$unit\"\nif ! systemctl is-active --quiet \"$unit\"; then\n  for prop in Type=oneshot ActiveState=inactive LoadState=loaded Result=success ExecMainStatus=0; do\n    systemctl show \"$unit\" | grep -Fxq \"$prop\" || exit 1\n  done\n  systemctl show \"$unit\" | grep -Eq \u0027^ExecMainStartTimestampMonotonic=[1-9][0-9]*$\u0027 || exit 1\nfi\necho \"$unit: verified\"\n", unit, shellPrerequisite)
	}
	return plan, nil
}

func (s *runbookService) registerRemediation(mux *http.ServeMux, rootToken string) {
	mux.HandleFunc("GET /api/incidents/{id}/remediation", func(w http.ResponseWriter, r *http.Request) {
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", http.StatusNotFound)
			return
		}
		plan, err := remediationFor(incident, s)
		if err != nil {
			http.Error(w, strings.TrimSpace(err.Error()), http.StatusBadRequest)
			return
		}
		if plan.Executable {
			inventory, err := s.inventoryFor(incident)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			plan.Fingerprint = playbookFingerprint([]byte(plan.Playbook), inventory)
		}
		if plan.RepairPlaybook != "" {
			if inventory, err := s.inventoryFor(incident); err == nil {
				plan.RepairFingerprint = playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
				plan.AutoExecutionReady = s.execution && missingKeyPath(incident) == ""
				if !s.execution {
					plan.AutoBlockReason = "서버의 Ansible 실행 설정이 꺼져 있습니다."
				} else if missingKeyPath(incident) != "" {
					plan.AutoBlockReason = "필수 키 파일 누락을 먼저 해결해야 합니다."
				}
			} else {
				plan.AutoBlockReason = err.Error()
			}
		}
		respond(w, http.StatusOK, plan)
	})
	mux.HandleFunc("POST /api/incidents/{id}/remediation/authorize-auto", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(rootToken)) != 1 {
			http.Error(w, "administrator token required", http.StatusForbidden)
			return
		}
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", http.StatusNotFound)
			return
		}
		var request struct {
			Fingerprint string `json:"fingerprint"`
			Operator    string `json:"operator"`
		}
		if !decode(w, r, &request) {
			return
		}
		plan, err := remediationFor(incident, s)
		if err != nil || plan.Kind != "service-restart-review" || plan.RepairPlaybook == "" {
			http.Error(w, "no generated repair playbook", http.StatusBadRequest)
			return
		}
		if !s.execution || missingKeyPath(incident) != "" {
			http.Error(w, "Ansible execution is disabled or the incident has an unresolved prerequisite", http.StatusConflict)
			return
		}
		inventory, err := s.inventoryFor(incident)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
		if request.Fingerprint != fingerprint {
			http.Error(w, "reviewed playbook or node address changed", http.StatusConflict)
			return
		}
		if err := s.store.AuthorizeAutoRemediation(incident.ID, fingerprint, request.Operator); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusOK, map[string]string{"status": "authorized", "fingerprint": fingerprint})
	})
	for _, mode := range []string{"check", "execute"} {
		mux.HandleFunc(fmt.Sprintf("POST /api/incidents/{id}/remediation/%s", mode), func(w http.ResponseWriter, r *http.Request) {
			incident, ok := s.store.Get(r.PathValue("id"))
			if !ok {
				http.Error(w, "incident not found", http.StatusNotFound)
				return
			}
			var request struct {
				Fingerprint string `json:"fingerprint"`
			}
			if !decode(w, r, &request) {
				return
			}
			if request.Fingerprint == "" {
				http.Error(w, "미리 본 Playbook 지문이 필요합니다", http.StatusBadRequest)
				return
			}
			plan, err := remediationFor(incident, s)
			if err != nil || !plan.Executable || plan.Kind != "training-reset-failed" {
				http.Error(w, "이 장애에 실행 가능한 생성 Playbook이 없습니다", http.StatusBadRequest)
				return
			}
			run, err := s.runWithPlaybook(r.Context(), incident, mode, []byte(plan.Playbook), "generated-kiki-demo-fault-clear", request.Fingerprint)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			respond(w, http.StatusOK, run)
		})
	}
}
