package museumworker

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (Config, Request) {
	t.Helper()
	root := t.TempDir()
	job := strings.Repeat("a", 32)
	for _, p := range []string{filepath.Join("jobs", job, "project"), filepath.Join("jobs", job, "private"), filepath.Join("jobs", job, "artifacts"), filepath.Join("states", "fixture")} {
		if e := os.MkdirAll(filepath.Join(root, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	c := Config{Root: root, Image: "sha256:" + strings.Repeat("b", 64), Network: "none"}
	r := Request{Protocol: ProtocolVersion, Job: job, Workspace: "fixture", Image: c.Image, Network: "none", Tool: "sh", Workdir: "/work/project", Args: []string{"-n", "/work/project/main.sh"}}
	return c, r
}
func TestBoundary(t *testing.T) {
	c, r := fixture(t)
	a, e := c.Arguments(r)
	if e != nil {
		t.Fatal(e)
	}
	s := strings.Join(a, " ")
	if strings.Contains(s, ":/state:") || !strings.Contains(s, ":/run/museum:") {
		t.Fatal("Shell에 OpenTofu State가 연결됐습니다")
	}
	tofu := r
	tofu.Tool = "tofu"
	tofu.Args = []string{"show", "-json", "/artifacts/review.tfplan"}
	tofu.CapturePlan = true
	tofuArgs, e := c.Arguments(tofu)
	if e != nil {
		t.Fatal(e)
	}
	mounts := strings.Join(tofuArgs, " ")
	if !strings.Contains(mounts, ":/state:") || strings.Contains(mounts, ":/run/museum:") {
		t.Fatal("OpenTofu State 또는 SSH 마운트 설정이 올바르지 않습니다", mounts)
	}
	old := r
	old.Protocol = 0
	if _, e := c.Arguments(old); e == nil {
		t.Fatal("기존 워커 프로토콜을 허용했습니다")
	}
	for _, want := range []string{"--read-only", "--cap-drop=all", "--userns=keep-id", c.Image, "--pull=never"} {
		if !strings.Contains(s, want) {
			t.Fatal("격리 옵션 누락", want)
		}
	}
	for _, change := range []func(*Request){func(r *Request) { r.Job = "../escape" }, func(r *Request) { r.Workspace = "../escape" }, func(r *Request) { r.Image = "latest" }, func(r *Request) { r.Network = "host" }, func(r *Request) { r.Tool = "podman" }, func(r *Request) { r.Workdir = "/work/project/../../etc" }, func(r *Request) { r.Input = make([]byte, (128<<10)+1) }} {
		bad := r
		change(&bad)
		if _, e := c.Arguments(bad); e == nil {
			t.Fatal("허용 범위 밖 요청 수락", bad.Tool)
		}
	}
	c.Token = strings.Repeat("c", 64)
	if _, e := c.Arguments(r); e == nil {
		t.Fatal("미인증 요청 수락")
	}
	r.Token = c.Token
	if _, e := c.Arguments(r); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"tcp://0.0.0.0:18092", "tcp://192.0.2.1:18092", "tcp://localhost:18092"} {
		if _, _, e := endpoint(v); e == nil {
			t.Fatal("루프백 IP 이외의 바인딩 수락")
		}
	}
	if e := Serve(context.Background(), "tcp://127.0.0.1:0", Config{Root: c.Root, Image: c.Image, Network: c.Network}); e == nil {
		t.Fatal("인증 없는 TCP 리스너 허용")
	}
	p := filepath.Join(c.Root, "jobs", r.Job, "project")
	if e := os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(t.TempDir(), p); e == nil {
		if _, e := c.Arguments(r); e == nil {
			t.Fatal("링크 경로 수락")
		}
	}
}
func TestUnixProtocolAndCancellation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Unix 소켓 검사")
	}
	c, r := fixture(t)
	c.Token = strings.Repeat("d", 64)
	r.Token = c.Token
	tool := filepath.Join(t.TempDir(), "podman-fixture")
	if e := os.WriteFile(tool, []byte("#!/bin/sh\n[ \"$1\" = rm ] && exit 0\ncase \"$*\" in *slow-fixture*) exec sleep 30;; esac\nprintf bridge-ok\n"), 0700); e != nil {
		t.Fatal(e)
	}
	c.Podman = tool
	socket := filepath.Join(t.TempDir(), "worker.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, socket, c) }()
	defer func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(3 * time.Second):
			t.Error("워커 종료 지연")
		}
	}()
	for i := 0; i < 100; i++ {
		if _, e := os.Stat(socket); e == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	out, e := Run(ctx, socket, r)
	if e != nil || out.ExitCode != 0 || out.Output != "bridge-ok" {
		t.Fatal(out, e)
	}
	for i := 0; i < 20; i++ {
		next, e := Run(ctx, socket, r)
		if e != nil || next.ExitCode != 0 || next.Error != "" {
			t.Fatal("연속 명령 사이 실행 슬롯 미반환", next, e)
		}
	}
	unauth := r
	unauth.Token = "wrong"
	out, e = Run(ctx, socket, unauth)
	if e != nil || out.Error != "워커 인증 실패" {
		t.Fatal("미인증 연결 차단 실패", out, e)
	}
	bad := r
	bad.Network = "host"
	out, e = Run(ctx, socket, bad)
	if e != nil || out.Error == "" {
		t.Fatal("잘못된 요청 미차단", out, e)
	}
	r.Args = []string{"slow-fixture"}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	_, e = Run(short, socket, r)
	if e == nil {
		t.Fatal("취소된 요청이 성공했습니다")
	}
}

func TestParallelJobsKeepJobAndWorkspaceExclusive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Unix 소켓 검사")
	}
	c, first := fixture(t)
	first.Tool, first.Args = "tofu", []string{"slow-fixture"}
	second := first
	second.Job = strings.Repeat("c", 32)
	for _, dir := range []string{"project", "private", "artifacts"} {
		if err := os.MkdirAll(filepath.Join(c.Root, "jobs", second.Job, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	started := filepath.Join(c.Root, "started")
	t.Setenv("MUSEUM_WORKER_TEST_STARTED", started)
	c.Podman = filepath.Join(c.Root, "podman-fixture")
	sh := "#!/bin/sh\n[ \"$1\" = rm ] && exit 0\ncase \"$*\" in *slow-fixture*) touch \"$MUSEUM_WORKER_TEST_STARTED\"; exec sleep 30;; esac\nprintf bridge-ok\n"
	if err := os.WriteFile(c.Podman, []byte(sh), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	socket := filepath.Join(t.TempDir(), "worker.sock")
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, socket, c) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitForFile := func(path string) {
		t.Helper()
		for ctx.Err() == nil {
			if _, err := os.Stat(path); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("fixture did not become ready: %s", filepath.Base(path))
	}
	waitForFile(socket)
	firstDone := make(chan error, 1)
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	go func() {
		_, err := Run(firstCtx, socket, first)
		firstDone <- err
	}()
	waitForFile(started)
	duplicate := first
	duplicate.Args = []string{"fast"}
	if out, err := Run(ctx, socket, duplicate); err != nil || !strings.Contains(out.Error, "같은 Museum 작업") {
		t.Fatalf("same job: %+v, %v", out, err)
	}
	second.Args = []string{"fast"}
	if out, err := Run(ctx, socket, second); err != nil || !strings.Contains(out.Error, "같은 OpenTofu Workspace") {
		t.Fatalf("same workspace: %+v, %v", out, err)
	}
	second.Tool = "sh"
	if out, err := Run(ctx, socket, second); err != nil || out.ExitCode != 0 || out.Output != "bridge-ok" {
		t.Fatalf("independent Museum job: %+v, %v", out, err)
	}
	stopFirst()
	if err := <-firstDone; err == nil {
		t.Fatal("first job finished instead of waiting for cancellation")
	}
}
