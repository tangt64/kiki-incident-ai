package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

var executionAddressPattern = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

type incidentEnginePlan struct {
	Engine      string `json:"engine"`
	Host        string `json:"host"`
	Unit        string `json:"unit"`
	Code        string `json:"code"`
	Fingerprint string `json:"fingerprint"`
	Executable  bool   `json:"executable"`
	Reason      string `json:"reason,omitempty"`
	script      string
	address     string
	sshTarget   string
	password    string
	port        int
}

func (s *runbookService) incidentEnginePlan(incident core.Incident, engine string) (incidentEnginePlan, error) {
	if engine != "ansible" && engine != "shell" && engine != "opentofu" {
		return incidentEnginePlan{}, errors.New("Ansible, Shell, OpenTofu 중 하나를 선택하세요")
	}
	remediation, err := remediationFor(incident, s)
	if err != nil {
		return incidentEnginePlan{}, err
	}
	if remediation.Kind != "training-reset-failed" && remediation.Kind != "service-restart-review" && remediation.Kind != "container-start-review" && remediation.Kind != "managed-duplicate-retire" {
		return incidentEnginePlan{}, errors.New("이 장애에는 검증 가능한 실행 절차가 없습니다")
	}
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") {
		if incident.Unit != "incident-demo-runbook.service" || !incident.Demo {
			return incidentEnginePlan{}, errors.New("런북 생성형 모의 장애에서만 세 가지 대응안을 미리 볼 수 있습니다")
		}
		p := incidentEnginePlan{Engine: engine, Host: incident.Host, Unit: incident.Unit, Reason: "모의 장애 미리보기입니다. 실제 노드에 연결하거나 실행할 수 없습니다."}
		switch engine {
		case "ansible":
			p.Code = remediation.RepairPlaybook
		case "shell":
			p.Code = remediation.RepairShellScript
		case "opentofu":
			p.Code = `terraform {
  required_version = ">= 1.6"
}

variable "target_host" {
  type = string
}

variable "allow_execution" {
  type    = bool
  default = false
}

resource "terraform_data" "incident_demo_preview" {
  input = var.target_host

  lifecycle {
    precondition {
      condition     = var.allow_execution && var.target_host != ""
      error_message = "Select an isolated test host and explicitly allow execution."
    }
  }

  provisioner "local-exec" {
    command = "ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -- ${var.target_host} sudo -n systemctl restart incident-demo-runbook.service && ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -- ${var.target_host} systemctl is-active incident-demo-runbook.service"
  }
}
`
		}
		p.Fingerprint = playbookFingerprint([]byte(engine+"\n"+p.Code), []byte(incident.Host))
		return p, nil
	}
	address := ""
	for _, node := range s.store.Nodes() {
		if node.Host == incident.Host && node.Registered {
			address = node.Address
			break
		}
	}
	if !executionAddressPattern.MatchString(address) {
		return incidentEnginePlan{}, errors.New("안전한 주소가 등록된 노드가 필요합니다")
	}
	script, playbook := remediation.ShellScript, remediation.Playbook
	if remediation.Kind == "service-restart-review" || remediation.Kind == "container-start-review" {
		script, playbook = remediation.RepairShellScript, remediation.RepairPlaybook
	}
	if script == "" || playbook == "" {
		return incidentEnginePlan{}, errors.New("실행 절차가 비어 있습니다")
	}
	script = strings.ReplaceAll(script, "sudo systemctl", "sudo -n systemctl")
	credential := sshCredential{}
	if s.credentials != nil {
		credential = s.credentials.get(incident.Host)
	}
	target := address
	if credential.User != "" {
		target = credential.User + "@" + address
	}
	p := incidentEnginePlan{Engine: engine, Host: incident.Host, Unit: incident.Unit, Executable: true, script: script, address: address, sshTarget: target, password: credential.Password, port: credential.port()}
	switch engine {
	case "ansible":
		p.Code = playbook
	case "shell":
		p.Code = script
	case "opentofu":
		// OpenTofu is an orchestrator here: local-exec sends the reviewed fixed script over SSH.
		// No provider credentials or arbitrary HCL from the browser are accepted.
		encoded := base64.StdEncoding.EncodeToString([]byte(script))
		ssh := "ssh -T -o BatchMode=yes"
		if credential.Password != "" {
			ssh = "sshpass -e ssh -T -o BatchMode=no -o NumberOfPasswordPrompts=1"
		}
		command := fmt.Sprintf("printf '%%s' '%s' | base64 -d | %s -p %d -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -- %s sh -s", encoded, ssh, credential.port(), target)
		p.Code = fmt.Sprintf("terraform {\n  required_version = \">= 1.6\"\n}\nresource \"terraform_data\" \"incident_action\" {\n  input = %s\n  provisioner \"local-exec\" {\n    command = %s\n  }\n}\n", yamlString(incident.ID), yamlString(command))
	}
	inventory, err := s.inventoryFor(incident)
	if err != nil {
		return incidentEnginePlan{}, err
	}
	if engine == "ansible" {
		p.Fingerprint = playbookFingerprint([]byte(p.Code), inventory)
	} else {
		p.Fingerprint = playbookFingerprint([]byte(engine+"\n"+p.Code), inventory)
	}
	return p, nil
}

func (s *runbookService) executeIncidentEngine(ctx context.Context, incident core.Incident, p incidentEnginePlan, mode string) (core.RunbookRun, error) {
	if err := s.storage.guard(); err != nil {
		return core.RunbookRun{}, err
	}
	ctx = storageContext(ctx, s.storage)
	if mode != "check" && mode != "execute" {
		return core.RunbookRun{}, errors.New("invalid execution mode")
	}
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") {
		return core.RunbookRun{}, errors.New("모의 Incident는 원격 실행하지 않습니다")
	}
	if p.Engine == "ansible" {
		policy := func(current core.Incident) error {
			if err := s.manualExecutionEligible(current, p, mode); err != nil {
				return err
			}
			if mode == "execute" {
				return validPriorEngineCheck(current, "generated-"+p.Engine+"-"+p.Unit, p.Fingerprint)
			}
			return nil
		}
		return s.runWithPlaybookPolicy(ctx, incident, mode, []byte(p.Code), "generated-"+p.Engine+"-"+p.Unit, p.Fingerprint, policy)
	}
	if err := s.manualExecutionEligible(incident, p, mode); err != nil {
		return core.RunbookRun{}, err
	}
	runbookID := "generated-" + p.Engine + "-" + p.Unit
	if mode == "execute" {
		if err := validPriorEngineCheck(incident, runbookID, p.Fingerprint); err != nil {
			return core.RunbookRun{}, err
		}
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return core.RunbookRun{}, errors.New("다른 원격 작업이 진행 중입니다")
	}
	queueCtx, queueCancel := context.WithTimeout(ctx, 120*time.Second)
	defer queueCancel()
	release, err := s.store.AcquireNodeWork(queueCtx, incident.Host, fmt.Sprintf("%s:%d", p.address, p.port), p.Engine+"-"+mode)
	if err != nil {
		return core.RunbookRun{}, fmt.Errorf("노드 작업 대기 중단: %w", err)
	}
	defer release()
	current, ok := s.store.Get(incident.ID)
	if !ok {
		return core.RunbookRun{}, errors.New("Incident가 사라졌습니다")
	}
	if err := s.manualExecutionEligible(current, p, mode); err != nil {
		return core.RunbookRun{}, err
	}
	if mode == "execute" {
		if err := validPriorEngineCheck(current, runbookID, p.Fingerprint); err != nil {
			return core.RunbookRun{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	invoke := s.engineInvoke
	if invoke == nil {
		invoke = runIncidentEngineCommand
	}
	var finish func(error)
	if s.agentRuntime != nil {
		var e error
		finish, e = s.agentRuntime.beginContext(ctx, incident, p.address, p.port, p.Engine, mode)
		if e != nil {
			return core.RunbookRun{}, e
		}
	}
	if mode == "execute" && s.operations != nil {
		if e := s.operations.baseline(ctx, incident); e != nil {
			return core.RunbookRun{}, e
		}
	}
	output, runErr, steps := automaticExecution(ctx, mode, func(next string) ([]byte, error) { return invoke(ctx, p, next) }, func(class string) (string, error) {
		current, ok := s.store.Get(incident.ID)
		if !ok {
			return "Incident가 제거되어 자동 수정 중단", errors.New("incident removed")
		}
		if err := s.manualExecutionEligible(current, p, mode); err != nil {
			return "승인·최신 근거 재확인 실패", err
		}
		next, err := s.incidentEnginePlan(current, p.Engine)
		if err != nil {
			return "원본 복구 절차 재생성 실패", err
		}
		if next.Host != p.Host || next.Unit != p.Unit || next.address != p.address || next.port != p.port || next.sshTarget != p.sshTarget || next.password != p.password || next.Fingerprint != p.Fingerprint {
			return "검토한 복구 동작 또는 접속 정보 변경 · 새 승인 필요", errors.New("reviewed execution scope changed")
		}
		p = next
		return "동일 승인·노드·서비스의 검토된 복구 파일 재생성 및 재점검", nil
	})
	output = append(output, []byte(automaticRepairSummary(steps))...)
	if finish != nil {
		finish(runErr)
	}
	if ctx.Err() != nil {
		output = append(output, []byte("\n작업 취소/시간초과 · 원격 프로세스 종료 미확인\n")...)
	}
	exitCode := 0
	if runErr != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	return s.record(incident, mode, runbookID, p.Fingerprint, exitCode, limitOutput(output, runErr), steps)
}

func (s *runbookService) manualExecutionEligible(incident core.Incident, p incidentEnginePlan, mode string) error {
	if !inspectUnitPattern.MatchString(incident.Unit) && !s.extendedEnabled() {
		return errors.New("systemd 외 장애 처리가 꺼져 있습니다")
	}
	if incident.ResponseDecision != nil && incident.ResponseDecision.Need == "unnecessary" {
		return errors.New("진단 결과 복구 실행이 불필요합니다. 상태가 변경됐다면 재진단하세요")
	}
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") {
		return errors.New("모의 Incident는 원격 실행하지 않습니다")
	}
	if incident.Host != p.Host || incident.Unit != p.Unit {
		return errors.New("검토한 대상이 변경됐습니다")
	}
	if mode == "execute" && (incident.Status != "approved" || incident.ApprovedBy == "") {
		return errors.New("담당자의 Incident 승인이 필요합니다")
	}
	if mode == "check" && incident.Status != "analyzed" && incident.Status != "approved" {
		return errors.New("먼저 Incident를 진단하세요")
	}
	if containerID(incident.Unit) != "" {
		if incident.LastSeen.IsZero() || time.Since(incident.LastSeen) > 30*time.Minute || time.Until(incident.LastSeen) > 5*time.Minute {
			return errors.New("30분 이내의 최신 장애 근거가 필요합니다")
		}
		return nil
	}
	if missingKeyPath(incident) != "" {
		return errors.New("필수 키 파일 누락을 먼저 해결하세요")
	}
	for _, item := range incident.Evidence {
		message := strings.ToLower(item.Message)
		for _, blocker := range []string{"no such file", "permission denied", "configuration error", "syntax error", "dependency failed"} {
			if strings.Contains(message, blocker) {
				return fmt.Errorf("재시작 전 %q 근거를 해결하세요", blocker)
			}
		}
	}
	if incident.LastSeen.IsZero() || time.Since(incident.LastSeen) > 30*time.Minute || time.Until(incident.LastSeen) > 5*time.Minute {
		return errors.New("30분 이내의 최신 장애 근거가 필요합니다")
	}
	return nil
}

func validPriorEngineCheck(incident core.Incident, runbookID, fingerprint string) error {
	for _, run := range incident.RunbookRuns {
		if run.Mode == "execute" && (strings.HasPrefix(run.Runbook, "generated-") || run.Runbook == autoRepairRunbookID) {
			return errors.New("같은 Incident에서 복구 실행은 이미 한 번 시도했습니다")
		}
	}
	for i := len(incident.RunbookRuns) - 1; i >= 0; i-- {
		run := incident.RunbookRuns[i]
		if run.Runbook == runbookID && run.Mode == "check" && run.Fingerprint == fingerprint && run.ExitCode == 0 && time.Since(run.At) <= 15*time.Minute {
			return nil
		}
	}
	return errors.New("15분 이내에 성공한 동일 실행 방식의 점검이 필요합니다")
}

func runIncidentEngineCommand(ctx context.Context, p incidentEnginePlan, mode string) ([]byte, error) {
	if err := storageFromContext(ctx).guard(); err != nil {
		return nil, err
	}
	sshArgs := []string{"-T", "-p", fmt.Sprint(p.port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", p.sshTarget}
	sshBin := "ssh"
	if p.password != "" {
		sshBin = "sshpass"
		sshArgs = []string{"-e", "ssh", "-T", "-p", fmt.Sprint(p.port), "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", p.sshTarget}
	}
	sshRun := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, sshBin, args...)
		if p.password != "" {
			cmd.Env = append(os.Environ(), "SSHPASS="+p.password)
		}
		return cmd
	}
	if mode == "check" {
		syntax := exec.CommandContext(ctx, "sh", "-n")
		syntax.Stdin = strings.NewReader(p.script)
		if output, err := syntax.CombinedOutput(); err != nil {
			return output, err
		}
		if id := containerID(p.Unit); id != "" {
			sshArgs = append(sshArgs, "sudo", "-n", "podman", "inspect", "--format", "'{{.State.Status}} {{.State.ExitCode}}'", id)
		} else {
			sshArgs = append(sshArgs, "systemctl", "show", "--property=ActiveState", "--value", p.Unit)
		}
		output, err := sshRun(sshArgs...).CombinedOutput()
		if err != nil || p.Engine == "shell" {
			return output, err
		}
	}
	if p.Engine == "shell" {
		sshArgs = append(sshArgs, "sh", "-s")
		cmd := sshRun(sshArgs...)
		cmd.Stdin = strings.NewReader(p.script)
		return cmd.CombinedOutput()
	}
	dir, done, err := storageFromContext(ctx).workspace("tofu", ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(p.Code), 0600); err != nil {
		return nil, err
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "tofu", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "TF_INPUT=0")
		if p.password != "" {
			cmd.Env = append(cmd.Env, "SSHPASS="+p.password)
		}
		return cmd.CombinedOutput()
	}
	var output bytes.Buffer
	for _, args := range [][]string{{"init", "-backend=false", "-input=false", "-no-color"}, {"validate", "-no-color"}, {"plan", "-input=false", "-no-color", "-out=review.tfplan"}} {
		part, e := run(args...)
		output.Write(part)
		if e != nil {
			return output.Bytes(), e
		}
	}
	if mode == "execute" {
		part, e := run("apply", "-input=false", "-no-color", "review.tfplan")
		output.Write(part)
		return output.Bytes(), e
	}
	return output.Bytes(), nil
}

func (s *runbookService) registerExecutionEngines(mux *http.ServeMux, root string) {
	mux.HandleFunc("POST /api/incidents/{id}/engine/refresh-evidence", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return
		}
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		if containerID(incident.Unit) != "" && s.extendedEnabled() && !incident.Demo && incident.Status != "resolved" {
			d := s.assessContainer(r.Context(), incident)
			if d.Need != "required" {
				http.Error(w, d.Reason, 409)
				return
			}
			entry, _ := json.Marshal(map[string]string{"_HOSTNAME": incident.Host, "UNIT": incident.Unit, "PRIORITY": "3", "__REALTIME_TIMESTAMP": time.Now().UTC().Format(time.RFC3339Nano), "MESSAGE": "Podman container failed: SSH 확인 exited / nonzero exit"})
			if _, err := s.store.Ingest(strings.NewReader(string(entry)+"\n"), "ssh-podman", incident.Host, 1); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if _, err := s.store.Correlate(); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			updated, err := s.store.SetResponseDecision(incident.ID, d)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			respond(w, 200, map[string]any{"unit": updated.Unit, "state": d.ServiceState, "last_seen": updated.LastSeen})
			return
		}
		if incident.Status == "resolved" || incident.Demo || strings.HasPrefix(incident.Host, "demo-") || !inspectUnitPattern.MatchString(incident.Unit) {
			http.Error(w, "등록 노드의 미해결 systemd Incident만 다시 확인할 수 있습니다", 400)
			return
		}
		for _, run := range incident.RunbookRuns {
			if run.Mode == "execute" {
				http.Error(w, "이미 실행을 시도한 Incident입니다", 409)
				return
			}
		}
		plan, err := s.incidentEnginePlan(incident, "shell")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		args := []string{"-T", "-p", fmt.Sprint(plan.port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", plan.sshTarget, "systemctl", "is-failed", plan.Unit}
		sshBin := "ssh"
		if plan.password != "" {
			sshBin = "sshpass"
			args = append([]string{"-e", "ssh"}, args...)
			for i := range args {
				if args[i] == "BatchMode=yes" {
					args[i] = "BatchMode=no"
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, sshBin, args...)
		if plan.password != "" {
			command.Env = append(os.Environ(), "SSHPASS="+plan.password)
		}
		output, err := command.CombinedOutput()
		if err != nil {
			http.Error(w, "SSH 상태 확인 실패: "+strings.TrimSpace(string(output)), 502)
			return
		}
		if strings.TrimSpace(string(output)) != "failed" {
			http.Error(w, "서비스가 failed 상태가 아닙니다: "+strings.TrimSpace(string(output)), 409)
			return
		}
		entry, _ := json.Marshal(map[string]string{"_HOSTNAME": incident.Host, "UNIT": incident.Unit, "PRIORITY": "3", "__REALTIME_TIMESTAMP": time.Now().UTC().Format(time.RFC3339Nano), "MESSAGE": incident.Unit + ": failed 상태를 SSH로 다시 확인했습니다"})
		if _, err := s.store.Ingest(strings.NewReader(string(entry)+"\n"), "ssh-verify", incident.Host, 1); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if _, err := s.store.Correlate(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		updated, _ := s.store.Get(incident.ID)
		respond(w, 200, map[string]any{"unit": updated.Unit, "state": "failed", "last_seen": updated.LastSeen})
	})
	mux.HandleFunc("GET /api/incidents/{id}/engine-readiness", func(w http.ResponseWriter, r *http.Request) {
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		plan, err := s.incidentEnginePlan(incident, r.URL.Query().Get("engine"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		checkReason, executeReason := "", ""
		if err := s.manualExecutionEligible(incident, plan, "check"); err != nil {
			checkReason = err.Error()
		}
		if err := s.manualExecutionEligible(incident, plan, "execute"); err != nil {
			executeReason = err.Error()
		} else if err := validPriorEngineCheck(incident, "generated-"+plan.Engine+"-"+plan.Unit, plan.Fingerprint); err != nil {
			executeReason = err.Error()
		}
		respond(w, 200, map[string]any{"check_ready": checkReason == "", "check_reason": checkReason, "execute_ready": executeReason == "", "execute_reason": executeReason, "fingerprint": plan.Fingerprint})
	})
	mux.HandleFunc("GET /api/incidents/{id}/engine-plan", func(w http.ResponseWriter, r *http.Request) {
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		p, err := s.incidentEnginePlan(incident, r.URL.Query().Get("engine"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		task, err := s.saveTask(incident, p)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, task)
	})
	for _, mode := range []string{"check", "execute"} {
		mux.HandleFunc("POST /api/incidents/{id}/engine/"+mode, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
				http.Error(w, "administrator token required", 403)
				return
			}
			incident, ok := s.store.Get(r.PathValue("id"))
			if !ok {
				http.Error(w, "incident not found", 404)
				return
			}
			var req struct {
				Engine      string `json:"engine"`
				Fingerprint string `json:"fingerprint"`
			}
			if !decode(w, r, &req) {
				return
			}
			p, err := s.incidentEnginePlan(incident, req.Engine)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if req.Fingerprint == "" || req.Fingerprint != p.Fingerprint {
				http.Error(w, "미리 본 코드 또는 등록 노드가 변경됐습니다", 409)
				return
			}
			run, err := s.executeIncidentEngine(r.Context(), incident, p, mode)
			if err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
			respond(w, 200, run)
		})
	}
}
