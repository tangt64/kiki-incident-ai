package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"io"
	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/museumworker"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type museumTail struct{ b []byte }

func (w *museumTail) Write(p []byte) (int, error) {
	n := len(p)
	w.b = append(w.b, p...)
	if len(w.b) > 65536 {
		w.b = append([]byte{}, w.b[len(w.b)-65536:]...)
	}
	return n, nil
}
func museumReadRegular(p string) ([]byte, error) {
	info, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > 16<<20 {
		return nil, errors.New("작업 산출물이 일반 파일이 아니거나 너무 큽니다")
	}
	return os.ReadFile(p)
}
func museumFileHash(p string) (string, error) {
	b, e := museumReadRegular(p)
	if e != nil {
		return "", e
	}
	return codegen.Digest(string(b)), nil
}
func museumQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'" }
func (s *museumService) runNative(ctx context.Context, j *museumJob, mode string) (string, int, []museumPlanChange, error) {
	if runtime.GOOS != "linux" {
		return "", -1, nil, errors.New("실제 격리 워커는 Linux 또는 WSL의 서버에서 실행하세요")
	}
	root := filepath.Join(s.work, "jobs", j.ID)
	project := filepath.Join(root, "project")
	private := filepath.Join(root, "private")
	artifacts := filepath.Join(root, "artifacts")
	engine := j.Snapshot.Asset.Engine
	state := filepath.Join(s.work, "states", j.Snapshot.Template.Workspace)
	dirs := []string{s.work, filepath.Join(s.work, "jobs"), root, artifacts}
	if engine == "opentofu" {
		dirs = append(dirs, filepath.Join(s.work, "states"), state)
	}
	for _, dir := range dirs {
		if e := os.MkdirAll(dir, 0700); e != nil {
			return "", -1, nil, e
		}
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", -1, nil, errors.New("안전한 작업 디렉터리가 아닙니다")
		}
	}
	// The worker never mounts the parent job directory; only these fixed children.
	for _, dir := range []string{project, private} {
		if e := os.RemoveAll(dir); e != nil {
			return "", -1, nil, e
		}
		if e := os.Mkdir(dir, 0700); e != nil {
			return "", -1, nil, e
		}
	}
	defer os.RemoveAll(private)
	for _, f := range j.Snapshot.Version.Files {
		p := filepath.Join(project, filepath.FromSlash(f.Path))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return "", -1, nil, e
		}
		if e := os.WriteFile(p, []byte(f.Content), 0600); e != nil {
			return "", -1, nil, e
		}
	}
	templateVars := j.Snapshot.Template.Vars
	if templateVars == nil {
		templateVars = map[string]any{}
	}
	vars := map[string]any{}
	for k, v := range templateVars {
		vars[k] = v
	}
	targets := map[string]any{}
	credentials := make(map[string]sshCredential, len(j.Snapshot.Targets))
	known, _ := os.ReadFile(s.knownHosts)
	if len(known) > 4<<20 {
		return "", -1, nil, errors.New("known_hosts 크기를 확인하세요")
	}
	if err := os.WriteFile(filepath.Join(private, "known_hosts"), known, 0600); err != nil {
		return "", -1, nil, err
	}
	targetNodes := j.Snapshot.Targets
	if engine == "opentofu" {
		targetNodes = nil
	}
	for i, n := range targetNodes {
		c := s.creds(n.Host)
		if c.User != n.User || c.port() != n.Port {
			return "", -1, nil, errors.New("잠금 대기 이후 대상 SSH 접속 설정이 변경됐습니다")
		}
		credentials[n.Host] = c
		local := j.Snapshot.LocalTest && net.ParseIP(n.Address) != nil && net.ParseIP(n.Address).IsLoopback()
		if !local && c.User == "" {
			return "", -1, nil, errors.New("SSH 계정이 설정되지 않은 노드가 있습니다")
		}
		row := map[string]any{"address": n.Address, "user": c.User, "port": c.port(), "password": c.Password, "become_password": c.SudoPassword, "connection": "ssh", "key": ""}
		if local {
			row["connection"] = "local"
		}
		if c.IdentityFile != "" {
			key, e := os.ReadFile(c.IdentityFile)
			if e != nil {
				return "", -1, nil, e
			}
			p := "key_" + strconv.Itoa(i)
			if e = os.WriteFile(filepath.Join(private, p), key, 0600); e != nil {
				return "", -1, nil, e
			}
			row["key"] = "/run/museum/" + p
		}
		if !local && len(known) == 0 {
			return "", -1, nil, errors.New("기존 신뢰된 known_hosts 파일이 필요합니다")
		}
		targets[n.Host] = row
	}
	vars["museum_runtime_targets"] = targets
	if j.Snapshot.Asset.Engine == "ansible" {
		for k, v := range map[string]string{"ansible_host": "{{ museum_runtime_targets[inventory_hostname].address }}", "ansible_user": "{{ museum_runtime_targets[inventory_hostname].user }}", "ansible_port": "{{ museum_runtime_targets[inventory_hostname].port }}", "ansible_connection": "{{ museum_runtime_targets[inventory_hostname].connection }}", "ansible_password": "{{ museum_runtime_targets[inventory_hostname].password }}", "ansible_become_password": "{{ museum_runtime_targets[inventory_hostname].become_password }}", "ansible_ssh_private_key_file": "{{ museum_runtime_targets[inventory_hostname].key }}", "ansible_ssh_common_args": strings.Join(museumSSHTrust("/run/museum/known_hosts"), " ") + " -o ConnectTimeout=10 -o IdentitiesOnly=yes", "ansible_ssh_extra_args": "", "ansible_remote_tmp": "/tmp/kiki-museum-ansible"} {
			vars[k] = v
		}
	}
	encoded, _ := json.Marshal(vars)
	_ = os.WriteFile(filepath.Join(private, "vars.json"), encoded, 0600)
	inv, _ := json.Marshal(j.Snapshot.PublicInventory)
	_ = os.WriteFile(filepath.Join(private, "inventory.json"), inv, 0600)
	cfg := "[defaults]\nretry_files_enabled=False\nhost_key_checking=True\nroles_path=/work/project/roles:/work/project/" + path.Dir(j.Snapshot.Version.Entry) + "/roles\nlocal_tmp=/tmp/ansible-local\n[inventory]\nenable_plugins=host_list,yaml,ini\n"
	_ = os.WriteFile(filepath.Join(private, "ansible.cfg"), []byte(cfg), 0600)
	var output museumTail
	name := "kiki-museum-job-" + j.ID
	run := func(tool, workdir string, args []string, input io.Reader, writable bool) (string, int, error) {
		capturePlan := tool == "tofu" && museumworker.IsPlanShow(args)
		if s.workerSocket != "" {
			var data []byte
			if input != nil {
				var e error
				data, e = io.ReadAll(io.LimitReader(input, (128<<10)+1))
				if e != nil || len(data) > 128<<10 {
					return "", -1, errors.New("워커 입력 크기를 확인하세요")
				}
			}
			token := ""
			if p := os.Getenv("INCIDENT_MUSEUM_WORKER_TOKEN_FILE"); p != "" {
				b, e := os.ReadFile(p)
				if e != nil {
					return "", -1, errors.New("워커 인증 파일을 읽을 수 없습니다")
				}
				token = strings.TrimSpace(string(b))
			}
			result, e := museumworker.Run(ctx, s.workerSocket, museumworker.Request{Protocol: museumworker.ProtocolVersion, Token: token, Job: j.ID, Workspace: j.Snapshot.Template.Workspace, Image: j.Snapshot.Image, Network: j.Snapshot.Network, Tool: tool, Workdir: workdir, Args: args, Input: data, Writable: writable, CapturePlan: capturePlan})
			if e != nil {
				return "", -1, e
			}
			_, _ = output.Write([]byte(result.Output))
			if result.Error != "" {
				e = errors.New(result.Error)
			}
			return result.Output, result.ExitCode, e
		}
		mountMode := ":/work/project:ro,Z"
		if writable {
			mountMode = ":/work/project:rw,Z"
		}
		argv := []string{"run", "--interactive", "--rm", "--pull=never", "--name", name, "--network", s.network, "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=2", "--userns=keep-id", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m", "--volume", project + mountMode, "--volume", artifacts + ":/artifacts:rw,Z"}
		if tool == "tofu" {
			argv = append(argv, "--volume", state+":/state:rw,Z")
		} else {
			argv = append(argv, "--volume", private+":/run/museum:ro,Z")
		}
		argv = append(argv, "--workdir", workdir, "--env", "HOME=/tmp", "--env", "TF_IN_AUTOMATION=1", "--env", "TF_INPUT=0", "--env", "ANSIBLE_CONFIG=/run/museum/ansible.cfg", "--entrypoint", tool, j.Snapshot.Image)
		argv = append(argv, args...)
		cmd := exec.CommandContext(ctx, "podman", argv...)
		cmd.Stdin = input
		var current museumTail
		cmd.Stdout, cmd.Stderr = &current, &current
		e := museumworker.RunCommand(cmd, private, capturePlan)
		clean, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = exec.CommandContext(clean, "podman", "rm", "-f", name).Run()
		_, _ = output.Write(current.b)
		code := 0
		if e != nil {
			code = -1
			var exit *exec.ExitError
			if errors.As(e, &exit) {
				code = exit.ExitCode()
			}
		}
		return string(current.b), code, e
	}
	entry := "/work/project/" + j.Snapshot.Version.Entry
	if engine == "ansible" {
		aliases := []string{}
		for _, n := range j.Snapshot.Targets {
			aliases = append(aliases, n.Host)
		}
		args := []string{entry, "-i", "/run/museum/inventory.json", "--limit", strings.Join(aliases, ","), "--extra-vars", "@/run/museum/vars.json"}
		if mode == "check" {
			out, code, e := run("ansible-playbook", "/work/project", append(append([]string{}, args...), "--list-hosts"), nil, false)
			if e != nil {
				return string(output.b), code, nil, e
			}
			matches := regexp.MustCompile(`hosts\s*\(([0-9]+)\):`).FindAllStringSubmatch(out, -1)
			count := 0
			for _, m := range matches {
				n, _ := strconv.Atoi(m[1])
				count += n
			}
			if count == 0 {
				return string(output.b), -1, nil, errors.New("Playbook에 일치하는 대상이 없습니다")
			}
			if _, code, e = run("ansible-playbook", "/work/project", append(append([]string{}, args...), "--syntax-check"), nil, false); e != nil {
				return string(output.b), code, nil, e
			}
			args = append(args, "--check", "--diff")
		}
		_, code, e := run("ansible-playbook", "/work/project", args, nil, false)
		return string(output.b), code, nil, e
	}
	if engine == "shell" {
		shell := "sh"
		for _, f := range j.Snapshot.Version.Files {
			if f.Path == j.Snapshot.Version.Entry && strings.Contains(strings.SplitN(f.Content, "\n", 2)[0], "bash") {
				shell = "bash"
			}
		}
		if mode == "check" {
			_, code, e := run(shell, "/work/project", []string{"-n", entry}, nil, false)
			if e != nil {
				return string(output.b), code, nil, e
			}
		}
		code := 0
		for i, n := range j.Snapshot.Targets {
			local := j.Snapshot.LocalTest && net.ParseIP(n.Address) != nil && net.ParseIP(n.Address).IsLoopback()
			script := "true\n"
			if mode == "execute" {
				for _, f := range j.Snapshot.Version.Files {
					if f.Path == j.Snapshot.Version.Entry {
						script = f.Content
					}
				}
			}
			publicVars, _ := json.Marshal(templateVars)
			script = "export MUSEUM_VARS_JSON=" + museumQuote(string(publicVars)) + "\nexport MUSEUM_NODE=" + museumQuote(n.Host) + "\n" + script
			if local {
				_, code, e := run(shell, "/work/project", []string{"-s"}, strings.NewReader(script), false)
				if e != nil {
					return string(output.b), code, nil, e
				}
				continue
			}
			c := credentials[n.Host]
			key := ""
			if c.IdentityFile != "" {
				key = "/run/museum/key_" + strconv.Itoa(i)
			}
			password := c.Password != "" && key == ""
			args := museumShellSSHArgs(c.port(), "/run/museum/known_hosts", key, password)
			tool := "ssh"
			if password {
				if strings.ContainsAny(c.Password, "\r\n") {
					return string(output.b), -1, nil, errors.New("SSH 암호 형식을 확인하세요")
				}
				if err := os.WriteFile(filepath.Join(private, "ssh-password"), []byte(c.Password), 0600); err != nil {
					return string(output.b), -1, nil, err
				}
				args = append([]string{"-f", "/run/museum/ssh-password", "ssh"}, args...)
				tool = "sshpass"
			}
			args = append(args, "--", c.User+"@"+n.Address, shell+" -s")
			_, code, e := run(tool, "/work/project", args, strings.NewReader(script), false)
			if e != nil {
				return string(output.b), code, nil, e
			}
		}
		return string(output.b), code, nil, nil
	}
	if engine != "opentofu" {
		return "", -1, nil, errors.New("지원하지 않는 실행 엔진")
	}
	dir := path.Dir(j.Snapshot.Version.Entry)
	workdir := "/work/project"
	if dir != "." {
		workdir += "/" + dir
	}
	for _, f := range j.Snapshot.Version.Files {
		if strings.HasSuffix(f.Path, ".tf") {
			parsed, diags := hclsyntax.ParseConfig([]byte(f.Content), f.Path, hcl.InitialPos)
			if diags.HasErrors() {
				return "", -1, nil, errors.New("HCL 구문 오류")
			}
			for _, b := range parsed.Body.(*hclsyntax.Body).Blocks {
				if b.Type == "terraform" {
					for _, x := range b.Body.Blocks {
						if x.Type == "backend" || x.Type == "cloud" {
							return "", -1, nil, errors.New("Museum 관리 State를 사용합니다. 사용자 backend/cloud 구성은 실행하지 않습니다")
						}
					}
				}
			}
		}
	}
	backend := filepath.Join(project, filepath.FromSlash(dir), "_museum_backend.tf")
	if e := os.WriteFile(backend, []byte("terraform {\n backend \"local\" {\n path = \"/state/terraform.tfstate\"\n }\n}\n"), 0600); e != nil {
		return "", -1, nil, e
	}
	stateFile := filepath.Join(state, "terraform.tfstate")
	planFile := filepath.Join(artifacts, "review.tfplan")
	lockFile := filepath.Join(artifacts, "providers.lock")
	if mode == "execute" {
		hash, e := museumFileHash(stateFile)
		if e != nil || hash != j.StateHash {
			return "", -1, nil, errors.New("점검 후 State가 변경됐습니다. 새 작업을 만드세요")
		}
		hash, e = museumFileHash(planFile)
		if e != nil || hash != j.PlanHash || j.PlanHash == "" {
			return "", -1, nil, errors.New("검토한 Plan 파일이 변경됐습니다")
		}
		lock, e := museumReadRegular(lockFile)
		if e != nil {
			return "", -1, nil, e
		}
		if len(lock) > 0 {
			if e = os.WriteFile(filepath.Join(project, filepath.FromSlash(dir), ".terraform.lock.hcl"), lock, 0600); e != nil {
				return "", -1, nil, e
			}
		}
	}
	init := []string{"init", "-input=false", "-no-color"}
	if mode == "execute" {
		if info, e := os.Stat(filepath.Join(project, filepath.FromSlash(dir), ".terraform.lock.hcl")); e == nil && info.Size() > 0 {
			init = append(init, "-lockfile=readonly")
		}
	}
	if _, code, e := run("tofu", workdir, init, nil, true); e != nil {
		return string(output.b), code, nil, e
	}
	if mode == "execute" {
		_, code, e := run("tofu", workdir, []string{"apply", "-input=false", "-no-color", "/artifacts/review.tfplan"}, nil, true)
		return string(output.b), code, j.PlanChanges, e
	}
	if _, code, e := run("tofu", workdir, []string{"validate", "-no-color"}, nil, true); e != nil {
		return string(output.b), code, nil, e
	}
	// Template variables contain only ordinary data; provider credentials are not inherited.
	tfvars, _ := json.Marshal(templateVars)
	_ = os.WriteFile(filepath.Join(project, filepath.FromSlash(dir), "_museum.auto.tfvars.json"), tfvars, 0600)
	if _, code, e := run("tofu", workdir, []string{"plan", "-input=false", "-no-color", "-lock-timeout=10s", "-out=/artifacts/review.tfplan"}, nil, true); e != nil {
		return string(output.b), code, nil, e
	}
	hash, e := museumFileHash(planFile)
	if e != nil {
		return string(output.b), -1, nil, e
	}
	j.PlanHash = hash
	j.StateHash, e = museumFileHash(stateFile)
	if e != nil {
		return string(output.b), -1, nil, e
	}
	lock, e := museumReadRegular(filepath.Join(project, filepath.FromSlash(dir), ".terraform.lock.hcl"))
	if e != nil {
		return string(output.b), -1, nil, e
	}
	if len(lock) > 0 {
		_ = os.WriteFile(lockFile, lock, 0600)
	}
	_, code, e := run("tofu", workdir, []string{"show", "-json", "/artifacts/review.tfplan"}, nil, true)
	if e != nil {
		return "OpenTofu Plan의 변경 요약 수집에 실패했습니다.", code, nil, e
	}
	planJSON, e := museumReadRegular(filepath.Join(private, museumworker.PlanOutputName))
	if e != nil {
		return "OpenTofu Plan의 변경 요약을 읽을 수 없습니다.", -1, nil, e
	}
	var plan struct {
		Changes []struct {
			Address string `json:"address"`
			Change  struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if json.Unmarshal(planJSON, &plan) != nil {
		return "", -1, nil, errors.New("Plan JSON 검증 실패")
	}
	changes := []museumPlanChange{}
	for _, x := range plan.Changes {
		changes = append(changes, museumPlanChange{x.Address, x.Change.Actions})
	}
	// Do not store show -json output: it can contain sensitive values.
	return "OpenTofu init·validate·plan 완료. 저장된 Plan만 승인 범위에서 적용할 수 있습니다.", 0, changes, nil
}
