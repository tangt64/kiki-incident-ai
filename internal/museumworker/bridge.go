// Package museumworker provides a narrow Unix-socket boundary for the Museum
// runner. It never accepts arbitrary Podman options or host mount paths.
package museumworker

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Request struct {
	Protocol    int      `json:"protocol"`
	Token       string   `json:"token,omitempty"`
	Job         string   `json:"job"`
	Workspace   string   `json:"workspace"`
	Image       string   `json:"image"`
	Network     string   `json:"network"`
	Tool        string   `json:"tool"`
	Workdir     string   `json:"workdir"`
	Args        []string `json:"args"`
	Input       []byte   `json:"input"`
	Writable    bool     `json:"writable"`
	CapturePlan bool     `json:"capture_plan,omitempty"`
}
type Response struct {
	Output   string `json:"output"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}
type Config struct{ Root, Image, Network, Podman, Token string }

const (
	ProtocolVersion = 2
	MaxParallelJobs = 2
)

var jobName = regexp.MustCompile(`^[a-f0-9]{32}$`)
var workspaceName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
var digest = regexp.MustCompile(`^(?:[A-Za-z0-9_./:-]+@)?sha256:[a-f0-9]{64}$`)
var workdirName = regexp.MustCompile(`^/work/project(?:/[A-Za-z0-9_.-]+)*$`)

func (c Config) Validate() error {
	if !filepath.IsAbs(c.Root) || !digest.MatchString(c.Image) || (c.Network != "none" && c.Network != "slirp4netns") {
		return errors.New("워커 경로·이미지 digest·네트워크 설정을 확인하세요")
	}
	return nil
}
func safeDir(root, relative string) (string, error) {
	p := root
	for _, part := range append([]string{""}, strings.Split(relative, string(filepath.Separator))...) {
		if part != "" {
			p = filepath.Join(p, part)
		}
		info, e := os.Lstat(p)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("작업 디렉터리가 없거나 링크입니다")
		}
	}
	return p, nil
}
func (c Config) Arguments(r Request) ([]string, error) {
	if c.Token != "" && subtle.ConstantTimeCompare([]byte(r.Token), []byte(c.Token)) != 1 {
		return nil, errors.New("워커 인증 실패")
	}
	if r.Protocol != ProtocolVersion {
		return nil, errors.New("API와 Museum 워커 프로토콜 버전이 일치해야 합니다")
	}
	if e := c.Validate(); e != nil {
		return nil, e
	}
	tools := map[string]bool{"sh": true, "bash": true, "ansible-playbook": true, "tofu": true, "ssh": true, "sshpass": true}
	if !jobName.MatchString(r.Job) || !workspaceName.MatchString(r.Workspace) || r.Image != c.Image || r.Network != c.Network || !tools[r.Tool] || !workdirName.MatchString(r.Workdir) || strings.Contains(r.Workdir, "/../") || strings.HasSuffix(r.Workdir, "/..") || strings.Contains(r.Workdir, "/./") || strings.HasSuffix(r.Workdir, "/.") {
		return nil, errors.New("허용되지 않은 워커 요청입니다")
	}
	if len(r.Args) > 128 || len(r.Input) > 128<<10 {
		return nil, errors.New("워커 요청 크기 한도")
	}
	size := 0
	for _, v := range r.Args {
		size += len(v)
		if strings.ContainsRune(v, 0) {
			return nil, errors.New("잘못된 인자")
		}
	}
	if size > 64<<10 {
		return nil, errors.New("인자 크기 한도")
	}
	project, e := safeDir(c.Root, filepath.Join("jobs", r.Job, "project"))
	if e != nil {
		return nil, e
	}
	private, e := safeDir(c.Root, filepath.Join("jobs", r.Job, "private"))
	if e != nil {
		return nil, e
	}
	artifacts, e := safeDir(c.Root, filepath.Join("jobs", r.Job, "artifacts"))
	if e != nil {
		return nil, e
	}
	if r.CapturePlan && (r.Tool != "tofu" || !IsPlanShow(r.Args)) {
		return nil, errors.New("Plan JSON 수집 명령이 올바르지 않습니다")
	}
	mode := ":/work/project:ro,z"
	if r.Writable {
		mode = ":/work/project:rw,z"
	}
	a := []string{"run", "--interactive", "--rm", "--pull=never", "--name", "kiki-museum-job-" + r.Job, "--label", "kiki.museum.worker=true", "--network", c.Network, "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=2", "--userns=keep-id", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m", "--volume", project + mode, "--volume", artifacts + ":/artifacts:rw,z"}
	if r.Tool == "tofu" {
		state, err := safeDir(c.Root, filepath.Join("states", r.Workspace))
		if err != nil {
			return nil, err
		}
		a = append(a, "--volume", state+":/state:rw,z")
	} else {
		a = append(a, "--volume", private+":/run/museum:ro,z")
	}
	a = append(a, "--workdir", r.Workdir, "--env", "HOME=/tmp", "--env", "TF_IN_AUTOMATION=1", "--env", "TF_INPUT=0", "--env", "ANSIBLE_CONFIG=/run/museum/ansible.cfg", "--entrypoint", r.Tool, c.Image)
	return append(a, r.Args...), nil
}

type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	n := len(p)
	t.b = append(t.b, p...)
	if len(t.b) > 65536 {
		t.b = append([]byte{}, t.b[len(t.b)-65536:]...)
	}
	return n, nil
}

func Run(ctx context.Context, socket string, r Request) (Response, error) {
	var out Response
	network, address, e := endpoint(socket)
	if e != nil {
		return out, e
	}
	conn, e := (&net.Dialer{}).DialContext(ctx, network, address)
	if e != nil {
		return out, e
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if e = json.NewEncoder(conn).Encode(r); e != nil {
		return out, e
	}
	e = json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&out)
	return out, e
}
func Serve(ctx context.Context, socket string, c Config) error {
	if e := c.Validate(); e != nil {
		return e
	}
	network, address, e := endpoint(socket)
	if e != nil {
		return e
	}
	if network == "tcp" && !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(c.Token) {
		return errors.New("루프백 워커에는 전용 256비트 인증 토큰이 필요합니다")
	}
	if _, e := os.Lstat(address); network == "unix" && e == nil {
		return errors.New("기존 소켓을 먼저 정리하세요")
	}
	listener, e := net.Listen(network, address)
	if e != nil {
		return e
	}
	defer listener.Close()
	if network == "unix" {
		defer os.Remove(address)
		if e = os.Chmod(address, 0600); e != nil {
			return e
		}
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	connections := make(chan struct{}, MaxParallelJobs+4)
	var workMu sync.Mutex
	active := make(map[string]string)
	reserve := func(r Request) (func(), error) {
		workMu.Lock()
		defer workMu.Unlock()
		if _, exists := active[r.Job]; exists {
			return nil, errors.New("같은 Museum 작업의 명령이 실행 중입니다")
		}
		workspace := ""
		if r.Tool == "tofu" {
			workspace = r.Workspace
			for _, runningWorkspace := range active {
				if runningWorkspace == workspace {
					return nil, errors.New("같은 OpenTofu Workspace의 명령이 실행 중입니다")
				}
			}
		}
		if len(active) >= MaxParallelJobs {
			return nil, errors.New("Museum 워커의 병렬 실행 한도에 도달했습니다")
		}
		active[r.Job] = workspace
		return func() {
			workMu.Lock()
			delete(active, r.Job)
			workMu.Unlock()
		}, nil
	}
	for {
		conn, e := listener.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		select {
		case connections <- struct{}{}:
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = json.NewEncoder(conn).Encode(Response{ExitCode: -1, Error: "Museum 워커 연결 한도에 도달했습니다"})
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-connections }()
			send := func(out Response) {
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				_ = json.NewEncoder(conn).Encode(out)
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			var r Request
			d := json.NewDecoder(io.LimitReader(conn, 1<<20))
			d.DisallowUnknownFields()
			if e := d.Decode(&r); e != nil {
				send(Response{ExitCode: -1, Error: "잘못된 워커 요청"})
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			args, e := c.Arguments(r)
			if e != nil {
				send(Response{ExitCode: -1, Error: e.Error()})
				return
			}
			release, e := reserve(r)
			if e != nil {
				send(Response{ExitCode: -1, Error: e.Error()})
				return
			}
			commandCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			go func() { b := make([]byte, 1); _, _ = conn.Read(b); cancel() }()
			tool := c.Podman
			if tool == "" {
				tool = "podman"
			}
			cmd := exec.CommandContext(commandCtx, tool, args...)
			cmd.Stdin = strings.NewReader(string(r.Input))
			var output tail
			cmd.Stdout, cmd.Stderr = &output, &output
			e = RunCommand(cmd, filepath.Join(c.Root, "jobs", r.Job, "private"), r.CapturePlan)
			code := 0
			if e != nil {
				code = -1
				var x *exec.ExitError
				if errors.As(e, &x) {
					code = x.ExitCode()
				}
			}
			clean, done := context.WithTimeout(context.Background(), 10*time.Second)
			_ = exec.CommandContext(clean, tool, "rm", "-f", "kiki-museum-job-"+r.Job).Run()
			done()
			out := Response{Output: string(output.b), ExitCode: code}
			if e != nil {
				out.Error = e.Error()
			}
			// A successful reply lets the API submit the job's next command.
			release()
			send(out)
		}()
	}
}

func endpoint(value string) (string, string, error) {
	if strings.HasPrefix(value, "tcp://") {
		address := strings.TrimPrefix(value, "tcp://")
		host, _, e := net.SplitHostPort(address)
		if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return "", "", errors.New("TCP 워커는 루프백 주소만 허용합니다")
		}
		return "tcp", address, nil
	}
	return "unix", value, nil
}
