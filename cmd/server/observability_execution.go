package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

type observabilityBundle struct {
	Host       string            `json:"host"`
	Address    string            `json:"address"`
	Stack      string            `json:"stack"`
	Files      map[string]string `json:"files"`
	Script     string            `json:"script"`
	Playbook   string            `json:"playbook"`
	Inventory  string            `json:"inventory"`
	SSHPort    int               `json:"ssh_port"`
	credential sshCredential
}
type observabilityRun struct {
	Configuration   monitoringConfiguration    `json:"configuration"`
	Stages          []monitoringStage          `json:"stages,omitempty"`
	DashboardURL    string                     `json:"dashboard_url,omitempty"`
	AutomaticRepair []core.AutomaticRepairStep `json:"automatic_repair,omitempty"`
	Metric          string                     `json:"metric,omitempty"`
	Message         string                     `json:"message,omitempty"`
	DataStatus      string                     `json:"data_status,omitempty"`
	At              time.Time                  `json:"at"`
	Fingerprint     string                     `json:"fingerprint"`
	Host            string                     `json:"host"`
	Stack           string                     `json:"stack"`
	Engine          string                     `json:"engine"`
	Mode            string                     `json:"mode"`
	ExitCode        int                        `json:"exit_code"`
	Output          string                     `json:"output"`
}
type observabilityExecutor struct {
	storage      *storageService
	monitoring   *monitoringClient
	agentRuntime *executionAgentRuntime
	store        *core.Store
	credentials  *sshCredentialStore
	root         string
	mu           sync.Mutex
	busy         chan struct{}
	plans        map[string]observabilityBundle
	checks       map[string]time.Time
	runs         []observabilityRun
	path         string
	invoke       func(context.Context, observabilityBundle, string, string) ([]byte, error)
}

func newObservabilityExecutor(store *core.Store, root string) *observabilityExecutor {
	path := os.Getenv("INCIDENT_OBSERVABILITY_RUNS_FILE")
	if path == "" {
		path = os.Getenv("INCIDENT_DATA")
		if path == "" {
			path = "data/incidents.json"
		}
		path += ".observability-runs.json"
	}
	e := &observabilityExecutor{store: store, root: root, busy: make(chan struct{}, 1), plans: map[string]observabilityBundle{}, checks: map[string]time.Time{}, path: path}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &e.runs); err != nil {
			e.runs = nil
		}
	}
	interrupted := false
	for i := range e.runs {
		if e.runs[i].ExitCode < 0 {
			e.runs[i].ExitCode = 1
			e.runs[i].DataStatus = "failed"
			e.runs[i].Message = e.runs[i].Host + " 노드의 이전 설치 실행 중단 · 서버 재시작으로 결과 확인 필요"
			e.runs[i].Output += "\n[자동 검사] 재시작 전에 완료되지 않은 작업입니다. 실제 적용 상태 확인 후 새 구성을 생성하세요. 자동 재실행하지 않습니다."
			e.runs[i].AutomaticRepair = append(e.runs[i].AutomaticRepair, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "interrupted", Classification: "manual", Action: "서버 재시작 시 미확정 작업 감지 · 원격 상태 확인 필요"})
			interrupted = true
		}
	}
	if interrupted {
		if err := e.saveRuns(); err != nil {
			log.Printf("interrupted observability record save failed: %v", err)
		}
	}
	return e
}
func (e *observabilityExecutor) put(bundle observabilityBundle) string {
	data, _ := json.Marshal(bundle)
	sum := sha256.Sum256(data)
	fingerprint := hex.EncodeToString(sum[:])
	e.mu.Lock()
	e.plans[fingerprint] = bundle
	e.mu.Unlock()
	return fingerprint
}
func (e *observabilityExecutor) saveRuns() error {
	if err := os.MkdirAll(filepath.Dir(e.path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(e.runs, "", "  ")
	if err != nil {
		return err
	}
	temp := e.path + ".tmp"
	if err := os.WriteFile(temp, data, 0600); err != nil {
		return err
	}
	return os.Rename(temp, e.path)
}
func (e *observabilityExecutor) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/observability/runs", func(w http.ResponseWriter, r *http.Request) {
		if !canReadMonitoring(r, e.root) {
			http.Error(w, "authenticated token required", 403)
			return
		}
		e.mu.Lock()
		runs := append([]observabilityRun{}, e.runs...)
		e.mu.Unlock()
		respond(w, 200, runs)
	})
	for _, mode := range []string{"check", "execute"} {
		mux.HandleFunc("POST /api/observability/"+mode, func(w http.ResponseWriter, r *http.Request) {
			if !e.admin(w, r) {
				return
			}
			var req struct {
				Fingerprint string `json:"fingerprint"`
				Engine      string `json:"engine"`
			}
			if !decode(w, r, &req) {
				return
			}
			run, err := e.run(r.Context(), req.Fingerprint, req.Engine, mode)
			if err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
			respond(w, 200, run)
		})
	}
}
func (e *observabilityExecutor) admin(w http.ResponseWriter, r *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(e.root)) == 1 {
		return true
	}
	http.Error(w, "administrator token required", 403)
	return false
}
func (e *observabilityExecutor) run(ctx context.Context, fingerprint, engine, mode string) (observabilityRun, error) {
	if err := e.storage.guard(); err != nil {
		return observabilityRun{}, err
	}
	ctx = storageContext(ctx, e.storage)
	if engine != "ansible" && engine != "shell" && engine != "opentofu" {
		return observabilityRun{}, errors.New("select Ansible, OpenTofu or Shell")
	}
	e.mu.Lock()
	bundle, ok := e.plans[fingerprint]
	e.mu.Unlock()
	if !ok || fingerprint == "" {
		return observabilityRun{}, errors.New("구성 미리보기를 다시 생성하세요")
	}
	registered := false
	for _, node := range e.store.Nodes() {
		if node.Registered && node.Host == bundle.Host && node.Address == bundle.Address {
			registered = true
			break
		}
	}
	if !registered || !executionAddressPattern.MatchString(bundle.Address) {
		return observabilityRun{}, errors.New("등록 노드 주소가 변경됐습니다")
	}
	if e.credentials != nil {
		bundle.credential = e.credentials.get(bundle.Host)
	}
	if bundle.SSHPort != 0 && bundle.SSHPort != bundle.credential.port() {
		return observabilityRun{}, errors.New("SSH 포트가 변경됐습니다. 설치 구성을 다시 생성하세요")
	}
	select {
	case e.busy <- struct{}{}:
		defer func() { <-e.busy }()
	default:
		return observabilityRun{}, errors.New("다른 설치 작업이 진행 중입니다")
	}
	credentialHash := sha256.Sum256([]byte(bundle.credential.User + "\x00" + bundle.credential.Password + "\x00" + bundle.credential.SudoPassword))
	queueCtx, queueCancel := context.WithTimeout(ctx, 3*time.Minute)
	defer queueCancel()
	release, err := e.store.AcquireNodeWork(queueCtx, bundle.Host, fmt.Sprintf("%s:%d", bundle.Address, bundle.credential.port()), "monitoring-"+mode)
	if err != nil {
		return observabilityRun{}, fmt.Errorf("노드 작업 대기 중단: %w", err)
	}
	defer release()
	// Removal and execution share this gate; recheck cached plans after acquiring it.
	registered = false
	for _, node := range e.store.Nodes() {
		if node.Registered && node.Host == bundle.Host && node.Address == bundle.Address {
			registered = true
			break
		}
	}
	if !registered {
		return observabilityRun{}, errors.New("노드가 제거되었거나 주소가 변경됐습니다")
	}
	key := fingerprint + ":" + engine + ":" + hex.EncodeToString(credentialHash[:])
	e.mu.Lock()
	lastCheck := e.checks[key]
	already := false
	for _, run := range e.runs {
		if run.Fingerprint == fingerprint && run.Mode == "execute" {
			already = true
			break
		}
	}
	e.mu.Unlock()
	if mode == "execute" {
		if already {
			return observabilityRun{}, errors.New("이 구성의 설치 실행은 이미 시도했습니다")
		}
		if lastCheck.IsZero() || time.Since(lastCheck) > 15*time.Minute {
			return observabilityRun{}, errors.New("15분 이내 성공한 동일 방식의 실행 전 점검이 필요합니다")
		}
	}
	run := observabilityRun{At: time.Now().UTC(), Fingerprint: fingerprint, Host: bundle.Host, Stack: bundle.Stack, Engine: engine, Mode: mode, ExitCode: -1, Metric: observabilityMetricLabel(bundle), DataStatus: "unverified"}
	run.Configuration = configurationFromBundle(bundle)
	run.DashboardURL = monitoringURL(bundle.Host, run.Configuration.Metric)
	run.Message = observabilityCompletionMessage(run)
	if mode == "execute" {
		e.mu.Lock()
		e.runs = append(e.runs, run)
		err := e.saveRuns()
		e.mu.Unlock()
		if err != nil {
			return observabilityRun{}, err
		}
	}
	limit := 3 * time.Minute
	if mode == "execute" {
		limit = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	invoke := e.invoke
	if invoke == nil {
		invoke = runObservabilityCommand
	}
	var finish func(error)
	var runErr error
	if e.agentRuntime != nil {
		finish, runErr = e.agentRuntime.beginContext(ctx, core.Incident{Host: bundle.Host}, bundle.Address, bundle.credential.port(), engine, mode)
	}
	var output []byte
	if runErr == nil {
		var verifications []core.AutomaticRepairStep
		output, runErr, run.AutomaticRepair = automaticExecution(ctx, mode, func(next string) ([]byte, error) {
			part, err := invoke(ctx, bundle, engine, next)
			if next == "execute" {
				run.Configuration.Installed = err == nil
				run.Stages = []monitoringStage{{"installation", "설치 완료", "complete", "설치 실행 종료 코드 0"}, {"collection", "수집 확인", "waiting", "실제 수집 검증 대기"}, {"rules", "규칙 적용 확인", "waiting", "실제 규칙 조회 대기"}, {"display", "화면 연결 완료", "waiting", "실제 그래프/로그 조회 대기"}}
				if err != nil {
					run.Stages[0].Status = "failed"
					run.Stages[0].Detail = "설치 실패 · 일부 적용 여부 확인 필요"
				}
			}
			if next == "execute" && err == nil && e.monitoring != nil {
				var detail string
				run.DataStatus, detail, err = e.verifyMonitoring(ctx, bundle, func(stages []monitoringStage) { run.Stages = stages })
				verifications = append(verifications, core.AutomaticRepairStep{At: time.Now().UTC(), Stage: "verify", Action: detail, Success: err == nil && run.DataStatus == "ready"})
				part = append(part, []byte("\n[실제 수집 검증] "+detail+"\n")...)
			}
			return part, err
		}, func(class string) (string, error) {
			if class == "artifact" {
				bundle.Playbook = observabilityPlaybook(bundle.Files)
				bundle.Script = obsShellScript(bundle.Address, bundle.Files, bundle.credential)
				return "동일 노드·검토한 파일에서 설치 실행 파일 재생성", nil
			}
			return "일시적인 연결/준비 오류 · 동일 대상 재점검", nil
		})
		run.AutomaticRepair = append(run.AutomaticRepair, verifications...)
		sort.SliceStable(run.AutomaticRepair, func(i, j int) bool { return run.AutomaticRepair[i].At.Before(run.AutomaticRepair[j].At) })
		output = append(output, []byte(automaticRepairSummary(run.AutomaticRepair))...)
		output = append(output, []byte("\n[모니터링 완료 단계]\n"+monitoringStageText(run.Stages))...)
	}
	if finish != nil {
		finish(runErr)
	}
	run.ExitCode = 0
	if runErr != nil {
		run.ExitCode = 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			run.ExitCode = exitErr.ExitCode()
		}
	}
	run.Output = limitOutput(output, runErr)
	run.Message = observabilityCompletionMessage(run)
	e.mu.Lock()
	if mode == "execute" {
		e.runs[len(e.runs)-1] = run
	} else {
		e.runs = append(e.runs, run)
		if run.ExitCode == 0 {
			e.checks[key] = run.At
		}
	}
	if len(e.runs) > 100 {
		e.runs = e.runs[len(e.runs)-100:]
	}
	saveErr := e.saveRuns()
	e.mu.Unlock()
	if saveErr != nil {
		return run, saveErr
	}
	if mode == "execute" {
		if _, err := e.store.AddAgentMessage(core.AgentMessage{RoundID: agentID("monitoring-"), Role: "executor", AgentName: "실행 에이전트", Host: run.Host, Source: "execution", Text: run.Message + " · 자동 오류 검사·수정 기록은 기록조회에서 확인합니다."}); err != nil {
			log.Printf("monitoring completion conversation save failed: %v", err)
		}
	}
	return run, nil
}

func observabilityMetricLabel(bundle observabilityBundle) string {
	var manifest struct {
		Metric string `json:"metric"`
	}
	_ = json.Unmarshal([]byte(bundle.Files["monitoring.json"]), &manifest)
	metric := map[string]string{"cpu_percent": "CPU", "memory_percent": "메모리", "disk_percent": "디스크", "up": "가용성"}[manifest.Metric]
	if metric == "" {
		metric = "지표"
	}
	if bundle.Stack == "loki" {
		return "로그"
	}
	if bundle.Stack == "both" {
		return metric + "·로그"
	}
	return metric
}

func observabilityCompletionMessage(run observabilityRun) string {
	label := run.Metric
	if label == "" {
		if run.Stack == "loki" {
			label = "로그"
		} else {
			label = "지표"
		}
	}
	if run.ExitCode < 0 {
		return fmt.Sprintf("%s 노드의 %s 모니터링 %s 결과 확인 필요", run.Host, label, map[string]string{"check": "점검", "execute": "구성 실행"}[run.Mode])
	}
	if run.Mode == "check" {
		if run.ExitCode == 0 {
			return fmt.Sprintf("%s 노드의 %s 모니터링 설치 전 점검 통과 · 구성 미적용", run.Host, label)
		}
		return fmt.Sprintf("%s 노드의 %s 모니터링 설치 전 점검 실패", run.Host, label)
	}
	if run.ExitCode == 0 {
		if run.DataStatus == "ready" {
			return fmt.Sprintf("%s 노드에 %s 모니터링 구성 완료 · 실제 수집·규칙 검증 통과", run.Host, label)
		}
		if run.DataStatus == "waiting" {
			return fmt.Sprintf("%s 노드에 %s 모니터링 구성 적용 · 최초 데이터 수집 대기", run.Host, label)
		}
		return fmt.Sprintf("%s 노드에 %s 모니터링 구성 완료", run.Host, label)
	}
	return fmt.Sprintf("%s 노드의 %s 모니터링 구성 실패 · 일부 적용 여부 확인 필요", run.Host, label)
}

func obsFiles(dir string, b observabilityBundle) error {
	for name, body := range b.Files {
		switch name {
		case "compose.yml", "prometheus.yml", "alerts.yml", "loki.yml", "alloy.alloy", "monitoring.json", "apply.py":
		default:
			return errors.New("unexpected generated filename")
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			return err
		}
	}
	vars := map[string]string{"ansible_host": b.Address}
	vars["ansible_port"] = fmt.Sprint(b.credential.port())
	if b.credential.User != "" {
		vars["ansible_user"] = b.credential.User
	}
	if b.credential.Password != "" {
		vars["ansible_password"] = b.credential.Password
	}
	if b.credential.SudoPassword != "" {
		vars["ansible_become_password"] = b.credential.SudoPassword
	}
	content, _ := json.Marshal(map[string]any{"observability": map[string]any{"hosts": map[string]any{"target": vars}}})
	inventory := string(content)
	for name, body := range map[string]string{"install.yml": b.Playbook, "inventory.json": inventory} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			return err
		}
	}
	return nil
}
func obsTar(files map[string]string) ([]byte, error) {
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		switch name {
		case "compose.yml", "prometheus.yml", "alerts.yml", "loki.yml", "alloy.alloy", "monitoring.json", "apply.py":
		default:
			return nil, errors.New("unexpected generated filename")
		}
		body := []byte(files[name])
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(body); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), tw.Close()
}
func runObservabilityCommand(ctx context.Context, b observabilityBundle, engine, mode string) ([]byte, error) {
	dir, done, err := storageFromContext(ctx).workspace("observability", ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := obsFiles(dir, b); err != nil {
		return nil, err
	}
	run := func(name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		if name == "ansible-playbook" {
			cmd.Env = append(os.Environ(), "ANSIBLE_HOST_KEY_CHECKING=True")
			if b.credential.Password != "" {
				cmd.Env = append(cmd.Env, "SSHPASS="+b.credential.Password)
			}
		}
		if name == "tofu" {
			cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "TF_INPUT=0")
			if b.credential.Password != "" {
				cmd.Env = append(cmd.Env, "SSHPASS="+b.credential.Password)
			}
		}
		return cmd.CombinedOutput()
	}
	if engine == "ansible" {
		var output bytes.Buffer
		steps := [][]string{{"--inventory", "inventory.json", "--list-hosts", "install.yml"}, {"--inventory", "inventory.json", "--syntax-check", "install.yml"}}
		if mode == "check" {
			steps = append(steps, []string{"--inventory", "inventory.json", "--check", "--diff", "install.yml"})
		} else {
			steps = append(steps, []string{"--inventory", "inventory.json", "install.yml"})
		}
		for _, args := range steps {
			part, e := run("ansible-playbook", args...)
			output.Write(part)
			if e != nil {
				return output.Bytes(), e
			}
		}
		return output.Bytes(), nil
	}
	preflight := obsSSHCommand(ctx, b, "sudo", "-n", "true")
	preflightOutput, err := preflight.CombinedOutput()
	if err != nil {
		return preflightOutput, err
	}
	if engine == "shell" && mode == "check" {
		return []byte("SSH 연결과 비대화형 sudo 확인 완료"), nil
	}
	if engine == "shell" {
		return applyObservabilityShell(ctx, b)
	}
	script := obsShellScript(b.Address, b.Files, b.credential)
	if err := os.WriteFile(filepath.Join(dir, "install.sh"), []byte(script), 0700); err != nil {
		return nil, err
	}
	hcl := obsTofuConfig(b.Host, b.Stack)
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(hcl), 0600); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	for _, args := range [][]string{{"init", "-backend=false", "-input=false", "-no-color"}, {"validate", "-no-color"}, {"plan", "-input=false", "-no-color", "-out=review.tfplan"}} {
		part, e := run("tofu", args...)
		output.Write(part)
		if e != nil {
			return output.Bytes(), e
		}
	}
	if mode == "execute" {
		part, e := run("tofu", "apply", "-input=false", "-no-color", "review.tfplan")
		output.Write(part)
		return output.Bytes(), e
	}
	return output.Bytes(), nil
}
func applyObservabilityShell(ctx context.Context, b observabilityBundle) ([]byte, error) {
	if b.credential.SudoPassword != "" {
		withoutPassword := b.credential
		withoutPassword.SudoPassword = ""
		if _, err := testSSHConnection(ctx, b.Address, withoutPassword, "sudo", "-n", "true"); err == nil {
			b.credential = withoutPassword
		}
	}
	tarData, err := obsTar(b.Files)
	if err != nil {
		return nil, err
	}
	steps := [][]string{{"sudo", "-n", "mkdir", "-p", "/opt/kiki-observability"}, {"sudo", "-n", "tar", "-C", "/opt/kiki-observability", "-xf", "-"}, {"sudo", "-n", "dnf", "install", "-y", "podman", "podman-compose", "python3"}, {"sudo", "-n", "python3", "/opt/kiki-observability/apply.py"}, {"sudo", "-n", "podman", "ps", "--format", "{{.Names}}"}}
	var output bytes.Buffer
	for i, args := range steps {
		cmd := obsSSHCommand(ctx, b, args...)
		if i == 1 {
			cmd.Stdin = sudoCommandInput(b.credential, bytes.NewReader(tarData))
		}
		part, e := cmd.CombinedOutput()
		output.Write(part)
		if e != nil {
			return output.Bytes(), e
		}
	}
	return output.Bytes(), nil
}
func obsSSHCommand(ctx context.Context, b observabilityBundle, args ...string) *exec.Cmd {
	needsPassword := b.credential.SudoPassword != "" && len(args) > 1 && args[0] == "sudo" && args[1] == "-n"
	args = sudoRemoteArgs(b.credential, args)
	target := b.Address
	if b.credential.User != "" {
		target = b.credential.User + "@" + target
	}
	base := []string{"-T", "-p", fmt.Sprint(b.credential.port()), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", target}
	if b.credential.IdentityFile != "" {
		base = append([]string{"-i", b.credential.IdentityFile, "-o", "IdentitiesOnly=yes"}, base...)
	}
	name := "ssh"
	if b.credential.Password != "" && b.credential.IdentityFile == "" {
		name = "sshpass"
		base = []string{"-e", "ssh", "-T", "-p", fmt.Sprint(b.credential.port()), "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", target}
	}
	cmd := exec.CommandContext(ctx, name, append(base, args...)...)
	if b.credential.Password != "" {
		cmd.Env = append(os.Environ(), "SSHPASS="+b.credential.Password)
	}
	if needsPassword {
		cmd.Stdin = sudoCommandInput(b.credential, nil)
	}
	return cmd
}
func obsShellScript(address string, files map[string]string, credentials ...sshCredential) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	target := address
	ssh := "ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -- "
	if len(credentials) > 0 {
		if credentials[0].User != "" {
			target = credentials[0].User + "@" + target
		}
		if credentials[0].Password != "" {
			ssh = "sshpass -e ssh -T -o BatchMode=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -- "
		}
		if credentials[0].IdentityFile != "" {
			ssh = "ssh -T -i " + credentials[0].IdentityFile + " -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -- "
		}
		ssh = strings.Replace(ssh, " -o StrictHostKeyChecking", fmt.Sprintf(" -p %d -o StrictHostKeyChecking", credentials[0].port()), 1)
	}
	ssh += target
	return "#!/bin/bash\nset -euo pipefail\ncd \"$(dirname \"$0\")\"\n" + ssh + " sudo -n mkdir -p /opt/kiki-observability\ntar -cf - " + strings.Join(names, " ") + " | " + ssh + " sudo -n tar -C /opt/kiki-observability -xf -\n" + ssh + " sudo -n dnf install -y podman podman-compose python3\n" + ssh + " sudo -n python3 /opt/kiki-observability/apply.py\n" + ssh + " sudo -n podman ps\n"
}

func obsTofuConfig(host, stack string) string {
	return fmt.Sprintf("terraform {\n  required_version = \">= 1.6\"\n}\nresource \"terraform_data\" \"observability\" {\n  input = %s\n  provisioner \"local-exec\" {\n    command = \"bash install.sh\"\n  }\n}\n", yamlString(host+"|"+stack))
}
