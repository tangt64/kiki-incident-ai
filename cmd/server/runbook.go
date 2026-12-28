package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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

const demoRunbookID = "kiki-demo-fault-clear"

var demoUnitPattern = regexp.MustCompile(`^kiki-demo-fault-(kubelet|containerd|network|firewall|agent)\.service$`)
var demoHostPattern = regexp.MustCompile(`^kiki-node-(0[1-9]|10)$`)

type runbookService struct {
	storage      *storageService
	operations   *operationsService
	automation   *automationSettings
	agentRuntime *executionAgentRuntime
	store        *core.Store
	credentials  *sshCredentialStore
	bin          string
	connection   string
	playbook     string
	execution    bool
	busy         chan struct{}
	invoke       func(context.Context, core.Incident, string) ([]byte, error)
	taskDiagnose func(context.Context, core.Incident, core.Incident) (string, error)
	taskRemote   liveDemoRemote
	workflow     chan struct{}
	engineInvoke func(context.Context, incidentEnginePlan, string) ([]byte, error)
}

func newRunbookService(store *core.Store) *runbookService {
	bin := os.Getenv("INCIDENT_ANSIBLE_PLAYBOOK")
	if bin == "" {
		bin = "ansible-playbook"
	}
	playbook := os.Getenv("INCIDENT_ANSIBLE_RUNBOOK")
	if playbook == "" {
		playbook = filepath.Join("runbooks", "kiki-demo-fault-clear.yml")
	}
	return &runbookService{agentRuntime: newExecutionAgentRuntime(store), store: store, bin: bin, connection: os.Getenv("INCIDENT_ANSIBLE_CONNECTION"), playbook: playbook, execution: os.Getenv("INCIDENT_ANSIBLE_EXECUTION_ENABLED") == "true", busy: make(chan struct{}, 2)}
}

func (s *runbookService) executeCommand(ctx context.Context, incident core.Incident, mode, inventory, playbook string) (output []byte, err error) {
	if err := s.storage.guard(); err != nil {
		return nil, err
	}
	if (mode == "check" || mode == "execute") && s.agentRuntime != nil {
		address := ""
		for _, node := range s.store.Nodes() {
			if node.Host == incident.Host {
				address = node.Address
				break
			}
		}
		port := 22
		if s.credentials != nil {
			port = s.credentials.get(incident.Host).port()
		}
		finish, e := s.agentRuntime.beginContext(ctx, incident, address, port, "ansible", mode)
		if e != nil {
			return nil, e
		}
		defer func() { finish(err) }()
	}
	if s.invoke != nil {
		return s.invoke(ctx, incident, mode)
	}
	return s.command(ctx, incident, mode, inventory, playbook).CombinedOutput()
}

func (s *runbookService) eligible(incident core.Incident) error {
	if incident.ResponseDecision != nil && incident.ResponseDecision.Need == "unnecessary" {
		return errors.New("진단 결과 복구 실행이 불필요합니다. 상태가 변경됐다면 재진단하세요")
	}
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") {
		return errors.New("모의 Incident는 실제 Ansible 대상이 아닙니다")
	}
	if incident.Status != "analyzed" && incident.Status != "approved" {
		return errors.New("진단된 Incident가 필요합니다")
	}
	if !demoUnitPattern.MatchString(incident.Unit) {
		return errors.New("시연 전용 kiki-demo-fault 서비스만 허용합니다")
	}
	if incidentSignal(incident) != "service-failed" {
		return errors.New("서비스 실패를 나타내는 journal 근거가 필요합니다")
	}
	if !demoHostPattern.MatchString(incident.Host) {
		return errors.New("kiki-node-01부터 kiki-node-10까지만 허용합니다")
	}
	for _, node := range s.store.Nodes() {
		if node.Host == incident.Host && node.Registered && node.Address != "" && core.IncidentMatchesNode(incident, node) {
			return nil
		}
	}
	return errors.New("주소가 등록된 시연 노드가 필요합니다")
}

func (s *runbookService) command(ctx context.Context, incident core.Incident, mode, inventory, playbook string) *exec.Cmd {
	args := []string{"--inventory", inventory, "--limit", incident.Host}
	switch mode {
	case "list":
		args = append(args, "--list-hosts")
	case "syntax":
		args = append(args, "--syntax-check")
	case "check":
		args = append(args, "--check", "--diff")
	}
	args = append(args, playbook, "--extra-vars", string(mustJSON(map[string]string{"demo_unit": incident.Unit})))
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Env = append(os.Environ(), "ANSIBLE_HOST_KEY_CHECKING=True")
	if s.credentials != nil {
		credential := s.credentials.get(incident.Host)
		if credential.Password != "" {
			cmd.Env = append(cmd.Env, "SSHPASS="+credential.Password)
		} else if credential.IdentityFile != "" {
			cmd.Env = append(cmd.Env, "ANSIBLE_PRIVATE_KEY_FILE="+credential.IdentityFile)
		}
	}
	return cmd
}

func mustJSON(value any) []byte {
	b, _ := json.Marshal(value)
	return b
}

func (s *runbookService) run(ctx context.Context, incident core.Incident, mode string) (core.RunbookRun, error) {
	playbook, err := os.ReadFile(s.playbook)
	if err != nil {
		return core.RunbookRun{}, fmt.Errorf("Runbook 파일을 읽을 수 없습니다: %w", err)
	}
	return s.runWithPlaybook(ctx, incident, mode, playbook, demoRunbookID, "")
}

func (s *runbookService) runWithPlaybook(ctx context.Context, incident core.Incident, mode string, playbook []byte, runbookID, expectedFingerprint string) (core.RunbookRun, error) {
	return s.runWithPlaybookPolicy(ctx, incident, mode, playbook, runbookID, expectedFingerprint, s.eligible)
}

func (s *runbookService) runWithPlaybookPolicy(ctx context.Context, incident core.Incident, mode string, playbook []byte, runbookID, expectedFingerprint string, eligible func(core.Incident) error) (core.RunbookRun, error) {
	if err := s.storage.guard(); err != nil {
		return core.RunbookRun{}, err
	}
	if err := eligible(incident); err != nil {
		return core.RunbookRun{}, err
	}
	if mode == "execute" && (!s.execution || incident.Status != "approved" || incident.ApprovedBy == "") {
		return core.RunbookRun{}, errors.New("실행 설정과 담당자 승인이 필요합니다")
	}
	if mode == "execute" && mixedService(incident) && resources(incident).any() {
		if s.mixedEndpoint(incident) == "" {
			return core.RunbookRun{}, errors.New(mixedHold)
		}
		if note := resources(incident).probe(ctx, core.GeneratedTask{Host: incident.Host, Unit: incident.Unit, IncidentID: incident.ID}, s.remoteTask, true); note != "" {
			return core.RunbookRun{}, errors.New(note)
		}
	}
	inventoryContent, err := s.inventoryFor(incident)
	if err != nil {
		return core.RunbookRun{}, err
	}
	fingerprint := playbookFingerprint(playbook, inventoryContent)
	if expectedFingerprint != "" && expectedFingerprint != fingerprint {
		return core.RunbookRun{}, errors.New("미리 본 Playbook 또는 등록 노드 주소가 변경됐습니다. 대응안을 다시 생성하세요")
	}
	if mode == "execute" {
		validCheck := false
		alreadyExecuted := false
		for i := len(incident.RunbookRuns) - 1; i >= 0; i-- {
			prior := incident.RunbookRuns[i]
			if prior.Mode == "execute" {
				alreadyExecuted = true
			}
			if prior.Mode == "check" {
				validCheck = !alreadyExecuted && prior.ExitCode == 0 && prior.Runbook == runbookID && prior.Fingerprint == fingerprint && prior.Target == incident.Host && time.Since(prior.At) <= 15*time.Minute
				break
			}
		}
		if !validCheck {
			return core.RunbookRun{}, errors.New("15분 이내에 성공한 동일 Runbook 실행 전 점검이 필요합니다")
		}
	}
	target, cred, err := liveDemoTarget(s.store, s.credentials, incident.Host)
	if err != nil {
		return core.RunbookRun{}, err
	}
	queueCtx, queueCancel := context.WithTimeout(ctx, 90*time.Second)
	defer queueCancel()
	release, err := s.store.AcquireNodeWork(queueCtx, incident.Host, fmt.Sprintf("%s:%d", target, cred.port()), "ansible-"+mode)
	if err != nil {
		return core.RunbookRun{}, fmt.Errorf("노드 작업 대기 중단: %w", err)
	}
	defer release()
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return core.RunbookRun{}, errors.New("다른 Ansible 점검이 진행 중입니다")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	if err := eligible(incident); err != nil {
		cancel()
		return core.RunbookRun{}, err
	}
	currentInventory, err := s.inventoryFor(incident)
	if err != nil {
		cancel()
		return core.RunbookRun{}, err
	}
	if !bytes.Equal(currentInventory, inventoryContent) {
		cancel()
		return core.RunbookRun{}, errors.New("노드 접속 정보가 변경됐습니다. 다시 점검하세요")
	}
	defer cancel()
	dir, done, err := s.storage.workspace("ansible", ctx)
	if err != nil {
		return core.RunbookRun{}, err
	}
	defer done()
	inventoryFile, err := os.CreateTemp(dir, "inventory-*.json")
	if err != nil {
		return core.RunbookRun{}, err
	}
	if err := inventoryFile.Chmod(0600); err != nil {
		inventoryFile.Close()
		return core.RunbookRun{}, err
	}
	if _, err := inventoryFile.Write(inventoryContent); err != nil {
		inventoryFile.Close()
		return core.RunbookRun{}, err
	}
	if err := inventoryFile.Close(); err != nil {
		return core.RunbookRun{}, err
	}
	inventory := inventoryFile.Name()
	playbookFile, err := os.CreateTemp(dir, "playbook-*.yml")
	if err != nil {
		return core.RunbookRun{}, err
	}
	if err := playbookFile.Chmod(0600); err != nil {
		playbookFile.Close()
		return core.RunbookRun{}, err
	}
	if _, err := playbookFile.Write(playbook); err != nil {
		playbookFile.Close()
		return core.RunbookRun{}, err
	}
	if err := playbookFile.Close(); err != nil {
		return core.RunbookRun{}, err
	}
	playbookPath := playbookFile.Name()
	invoke := func(next string) ([]byte, error) {
		current, ok := s.store.Get(incident.ID)
		if !ok {
			return nil, errors.New("incident removed")
		}
		if err := eligible(current); err != nil {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if next == "check" {
			if output, err := s.executeCommand(ctx, incident, "list", inventory, playbookPath); err != nil || !singleHostSelected(string(output), incident.Host) {
				if err == nil {
					err = errors.New("inventory에서 지정한 단일 호스트를 찾지 못했습니다")
				}
				return append([]byte("list-hosts: "), output...), err
			}
			if output, err := s.executeCommand(ctx, incident, "syntax", inventory, playbookPath); err != nil {
				return append([]byte("syntax-check: "), output...), err
			}
		}
		return s.executeCommand(ctx, incident, next, inventory, playbookPath)
	}
	if mode == "execute" && s.operations != nil {
		if e := s.operations.baseline(ctx, incident); e != nil {
			return core.RunbookRun{}, e
		}
	}
	output, err, steps := automaticExecution(ctx, mode, invoke, func(class string) (string, error) {
		current, ok := s.store.Get(incident.ID)
		if !ok {
			return "원본 Incident 확인 실패", errors.New("incident removed")
		}
		if err := eligible(current); err != nil {
			return "승인·정책 재확인 실패", err
		}
		latest, err := s.inventoryFor(current)
		if err != nil || !bytes.Equal(latest, inventoryContent) {
			return "노드 접속 정보 변경 · 중단", errors.New("reviewed inventory changed")
		}
		if err := os.WriteFile(inventory, inventoryContent, 0600); err != nil {
			return "인벤토리 복구 실패", err
		}
		if err := os.WriteFile(playbookPath, playbook, 0600); err != nil {
			return "Playbook 복구 실패", err
		}
		return "동일 승인 범위의 인벤토리·Playbook 복구 후 재점검", nil
	})
	exitCode := 0
	if err != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	output = append(output, []byte(automaticRepairSummary(steps))...)
	return s.record(incident, mode, runbookID, fingerprint, exitCode, limitOutput(output, err), steps)
}

func singleHostSelected(output, host string) bool {
	if !strings.Contains(output, "hosts (1):") {
		return false
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == host {
			return true
		}
	}
	return false
}

func (s *runbookService) inventoryFor(incident core.Incident) ([]byte, error) {
	for _, node := range s.store.Nodes() {
		if node.Host == incident.Host && node.Registered && node.Address != "" && core.IncidentMatchesNode(incident, node) {
			vars := map[string]string{"ansible_host": node.Address}
			if s.credentials != nil {
				credential := s.credentials.get(node.Host)
				vars["ansible_port"] = fmt.Sprint(credential.port())
				if credential.User != "" {
					vars["ansible_user"] = credential.User
				}
				if credential.Password != "" {
					vars["ansible_password"] = credential.Password
				}
				if credential.SudoPassword != "" {
					vars["ansible_become_password"] = credential.SudoPassword
				}
			}
			if s.connection != "" && s.connection != "ssh" {
				if s.connection != "local" || (node.Address != "127.0.0.1" && node.Address != "::1") {
					return nil, errors.New("local 연결은 등록 주소가 loopback인 시험 노드에서만 허용합니다")
				}
				vars["ansible_connection"] = "local"
			}
			return json.Marshal(map[string]any{"all": map[string]any{"hosts": map[string]any{node.Host: vars}}})
		}
	}
	return nil, errors.New("등록된 노드 주소가 없습니다")
}

func playbookFingerprint(playbook, inventory []byte) string {
	hash := sha256.New()
	hash.Write(playbook)
	hash.Write([]byte{0})
	hash.Write(inventory)
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func limitOutput(output []byte, err error) string {
	text := string(output)
	if len(text) > 16000 {
		text = text[:16000] + "\n[출력 생략]"
	}
	if err != nil {
		text += "\n" + err.Error()
	}
	return text
}

func (s *runbookService) record(incident core.Incident, mode, runbookID, fingerprint string, exitCode int, output string, automatic ...[]core.AutomaticRepairStep) (core.RunbookRun, error) {
	run := core.RunbookRun{At: time.Now().UTC(), Mode: mode, Runbook: runbookID, Target: incident.Host, Fingerprint: fingerprint, ExitCode: exitCode, Output: output}
	if len(automatic) > 0 {
		run.AutomaticRepair = automatic[0]
	}
	if err := s.store.RecordRunbook(incident.ID, run); err != nil {
		return core.RunbookRun{}, err
	}
	if mode == "execute" && s.operations != nil {
		if e := s.operations.finished(incident, run); e != nil {
			return run, e
		}
	}
	return run, nil
}

func (s *runbookService) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/incidents/{id}/runbook", func(w http.ResponseWriter, r *http.Request) {
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", http.StatusNotFound)
			return
		}
		err := s.eligible(incident)
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		respond(w, 200, map[string]any{"id": demoRunbookID, "unit": incident.Unit, "target": incident.Host, "eligible": err == nil, "reason": reason, "configured": err == nil, "execution_enabled": s.execution})
	})
	for _, mode := range []string{"check", "execute"} {
		mux.HandleFunc(fmt.Sprintf("POST /api/incidents/{id}/runbook/%s", mode), func(w http.ResponseWriter, r *http.Request) {
			incident, ok := s.store.Get(r.PathValue("id"))
			if !ok {
				http.Error(w, "incident not found", http.StatusNotFound)
				return
			}
			run, err := s.run(r.Context(), incident, mode)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			respond(w, 200, run)
		})
	}
}
