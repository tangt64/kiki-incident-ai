package main

import (
	"context"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var podmanScope = regexp.MustCompile(`^libpod-conmon-([a-f0-9]{64})\.scope$`)

func containerID(unit string) string {
	m := podmanScope.FindStringSubmatch(unit)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}
func (s *runbookService) extendedEnabled() bool {
	return s.automation != nil && s.automation.get().NonSystemd
}

// These commands never use free-form log or LLM text as arguments.
func extendedCommands(v core.Incident) [][]string {
	commands := [][]string{{"uptime"}, {"free", "-m"}, {"df", "-h"}, {"ss", "-tln"}, {"ps", "-eo", "pid,comm,%cpu,%mem", "--sort=-%cpu"}}
	if id := containerID(v.Unit); id != "" {
		commands = append(commands, []string{"sudo", "-n", "podman", "inspect", "--format", "'{{.State.Status}} {{.State.ExitCode}}'", id})
	}
	return commands
}
func extendedRemediation(v core.Incident, s *runbookService) (remediationPlan, error) {
	if !s.extendedEnabled() {
		return remediationPlan{}, errors.New("systemd 외 장애 처리가 꺼져 있습니다. 설정에서 확장 장애 검사·처리를 허용하세요")
	}
	p := remediationPlan{Kind: "inspect-only", Target: v.Host, Unit: v.Unit, Signal: incidentSignal(v), Reason: "CPU·메모리·디스크·네트워크 읽기 전용 검사입니다. 임의 프로세스 종료·파일 삭제는 수행하지 않습니다."}
	p.ShellScript = "#!/bin/sh\nset -eu\n"
	p.Playbook = fmt.Sprintf("---\n- name: Inspect node resources\n  hosts: %s\n  gather_facts: false\n  tasks:\n", yamlString(v.Host))
	for n, cmd := range extendedCommands(v) {
		// Presentation shell quotes are fixed literals; no incident text is interpolated.
		p.ShellScript += strings.Join(cmd, " ") + "\n"
		args := make([]string, len(cmd))
		for i, arg := range cmd {
			args[i] = yamlString(strings.ReplaceAll(strings.ReplaceAll(strings.Trim(arg, "'"), "{{", "{% raw %}{{"), "}}", "}}{% endraw %}"))
		}
		p.Playbook += fmt.Sprintf("    - name: Inspect resource %d\n      ansible.builtin.command:\n        argv: [%s]\n      changed_when: false\n      check_mode: false\n", n+1, strings.Join(args, ", "))
	}
	id := containerID(v.Unit)
	if id == "" || v.ResponseDecision == nil || v.ResponseDecision.Need != "required" || v.ResponseDecision.Source != "ssh-podman" {
		return p, nil
	}
	p.Kind = "container-start-review"
	p.Reason = "SSH로 오류 종료된 Podman 컨테이너를 확인했습니다. 동일 컨테이너 시작 후 running 상태를 검증합니다. 로그·설정 원인 확인이 선행되어야 합니다."
	p.RepairShellScript = fmt.Sprintf("#!/bin/sh\nset -eu\nid='%s'\ntest \"$(sudo -n podman inspect --format '{{.State.Status}}' \"$id\")\" = exited\ntest \"$(sudo -n podman inspect --format '{{.State.ExitCode}}' \"$id\")\" != 0\nsudo -n podman start \"$id\"\nsleep 2\ntest \"$(sudo -n podman inspect --format '{{.State.Status}}' \"$id\")\" = running\n", id)
	p.RepairPlaybook = fmt.Sprintf("---\n- name: Start reviewed failed Podman container\n  hosts: %s\n  gather_facts: false\n  become: true\n  tasks:\n    - name: Read current container state\n      ansible.builtin.command:\n        argv: [podman, inspect, --format, '{%% raw %%}{{.State.Status}} {{.State.ExitCode}}{%% endraw %%}', %s]\n      register: before\n      changed_when: false\n      check_mode: false\n    - name: Require failed exited container\n      ansible.builtin.assert:\n        that:\n          - before.stdout.split()[0] == 'exited'\n          - before.stdout.split()[1] != '0'\n    - name: Start reviewed container\n      ansible.builtin.command:\n        argv: [podman, start, %s]\n      when: not ansible_check_mode\n    - name: Wait for startup\n      ansible.builtin.pause:\n        seconds: 2\n      when: not ansible_check_mode\n    - name: Read running state\n      ansible.builtin.command:\n        argv: [podman, inspect, --format, '{%% raw %%}{{.State.Status}}{%% endraw %%}', %s]\n      register: after\n      changed_when: false\n      check_mode: false\n      when: not ansible_check_mode\n    - name: Verify running state\n      ansible.builtin.assert:\n        that: after.stdout == 'running'\n      when: not ansible_check_mode\n", yamlString(v.Host), yamlString(id), yamlString(id), yamlString(id))
	return p, nil
}

func (s *runbookService) assessContainer(ctx context.Context, v core.Incident) core.ResponseDecision {
	d := core.ResponseDecision{Need: "investigate", Runbook: "inspect", Source: "ssh-podman", CheckedAt: time.Now().UTC(), EvidenceCount: len(v.Evidence), Reason: "컨테이너 상태를 확인할 수 없습니다. rootful Podman 대상과 SSH·sudo 권한을 확인하세요.", NextAction: "확장 장애 검사 → 원인 검토"}
	address, cred, err := liveDemoTarget(s.store, s.credentials, v.Host)
	d.Address = address
	if err != nil {
		d.Reason += " " + err.Error()
		return d
	}
	remote := s.taskRemote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := remote(ctx, address, cred, "sudo", "-n", "podman", "inspect", "--format", "'{{.State.Status}} {{.State.ExitCode}}'", containerID(v.Unit))
	parts := strings.Fields(string(out))
	if err != nil || len(parts) != 2 {
		return d
	}
	d.ServiceState = parts[0]
	exitCode, parseErr := strconv.Atoi(parts[1])
	if parseErr != nil || exitCode < 0 {
		return d
	}
	if parts[0] == "exited" && exitCode != 0 {
		d.Need = "required"
		d.Runbook = "repair"
		d.Reason = "Podman 컨테이너의 오류 종료를 SSH로 확인했습니다. 원인을 검토한 후 동일 컨테이너 시작 절차를 생성할 수 있습니다."
		d.NextAction = "원인 검토 → 대응안 생성 → 승인 → 점검 → 실행 → running 검증"
	} else if parts[0] == "running" || parts[0] == "exited" && exitCode == 0 {
		d.Need = "unnecessary"
		d.Runbook = "none"
		d.Reason = "컨테이너가 실행 중이거나 정상 종료했습니다. 이 상태만으로 시작·재시작은 필요하지 않습니다. 애플리케이션 정상 여부는 별도 확인하세요."
		if parts[0] == "running" {
			health, e := remote(ctx, address, cred, "sudo", "-n", "podman", "inspect", "--format", "'{{if .State.Health}}{{.State.Health.Status}}{{end}}'", containerID(v.Unit))
			switch strings.TrimSpace(string(health)) {
			case "healthy":
				if e == nil {
					d.Reason = "컨테이너 실행 및 헬스 체크 정상 · 최초 장애 영향 확인 필요"
				}
			case "unhealthy", "starting":
				d.Need = "investigate"
				d.Runbook = "inspect"
				d.Reason = "컨테이너 실행 중 · 헬스 체크 미통과로 종결 보류"
			}
		}
	}
	return d
}

func (s *runbookService) registerExtendedIncidents(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/incident-capabilities", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, map[string]any{"non_systemd": s.extendedEnabled(), "scope": "resource inspection; rootful Podman failed exited containers; approved manual or authorized autonomous execution"})
	})
	mux.HandleFunc("PUT /api/settings/incident-scope", func(w http.ResponseWriter, r *http.Request) {
		if actor, ok := r.Context().Value(principalKey{}).(issuedToken); !ok || actor.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		var in struct {
			Enabled bool `json:"enabled"`
		}
		if !decode(w, r, &in) {
			return
		}
		if s.automation == nil {
			http.Error(w, "settings unavailable", 503)
			return
		}
		cfg := s.automation.get()
		cfg.NonSystemd = in.Enabled
		if err := s.automation.save(cfg); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, in)
	})
	mux.HandleFunc("POST /api/incidents/{id}/extended-inspect", func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		if !s.extendedEnabled() || v.Demo || v.ClusterProvider != "" || v.Status == "resolved" || inspectUnitPattern.MatchString(v.Unit) {
			http.Error(w, "등록 노드의 미해결 systemd 외 장애 및 확장 설정이 필요합니다", 409)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		if _, _, err := liveDemoTarget(s.store, s.credentials, v.Host); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		select {
		case s.busy <- struct{}{}:
			defer func() { <-s.busy }()
		default:
			http.Error(w, "다른 원격 작업이 진행 중입니다", 409)
			return
		}
		var finish func(error)
		if s.agentRuntime != nil {
			address, cred, _ := liveDemoTarget(s.store, s.credentials, v.Host)
			var err error
			finish, err = s.agentRuntime.beginContext(ctx, v, address, cred.port(), "shell", "inspect")
			if err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
		}
		t := core.GeneratedTask{Host: v.Host}
		var output strings.Builder
		exit := 0
		for _, args := range extendedCommands(v) {
			data, err := s.remoteTask(ctx, t, args...)
			output.WriteString("$ " + strings.Join(args, " ") + "\n" + limitOutput(data, err) + "\n")
			if err != nil {
				exit = 1
			}
		}
		if finish != nil {
			if exit != 0 {
				finish(errors.New("확장 검사 일부 실패"))
			} else {
				finish(nil)
			}
		}
		run, err := s.record(v, "inspect", "extended-node-inspection", "", exit, output.String())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, run)
	})
}
