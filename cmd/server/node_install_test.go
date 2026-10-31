package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeInstallerAuthorizationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RegisterNode("lab", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := openSSHCredentials(filepath.Join(dir, "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = credentials.save("lab", sshCredential{User: "rocky"}); err != nil {
		t.Fatal(err)
	}
	n := newNodeInstaller(store, credentials, filepath.Join(dir, "jobs.json"))
	entered := make(chan struct{})
	release := make(chan struct{})
	n.run = func(context.Context, string, sshCredential, string) ([]byte, error) {
		close(entered)
		<-release
		return []byte("intentional package failure"), context.DeadlineExceeded
	}
	mux := http.NewServeMux()
	n.register(mux, "admin")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/nodes/lab/install", strings.NewReader("{}")))
	if w.Code != 403 {
		t.Fatalf("unauthorized: %d", w.Code)
	}
	if _, err = n.start("lab"); err != nil {
		t.Fatal(err)
	}
	<-entered
	if _, err = n.start("lab"); err == nil {
		t.Fatal("parallel installation allowed")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		n.mu.Lock()
		done := n.jobs["lab"].Status == "failed"
		n.mu.Unlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond)
	}
	restored := newNodeInstaller(store, credentials, n.path)
	if restored.jobs["lab"].Status != "failed" || !strings.Contains(restored.jobs["lab"].Output, "intentional package failure") {
		t.Fatalf("record not restored: %+v", restored.jobs)
	}
}
func TestNodeInstallerRestartAndMissingCredentials(t *testing.T) {
	dir := t.TempDir()
	store, _ := core.Open(filepath.Join(dir, "data.json"))
	store.RegisterNode("lab", "192.0.2.10")
	credentials, _ := openSSHCredentials(filepath.Join(dir, "ssh.json"))
	n := newNodeInstaller(store, credentials, filepath.Join(dir, "jobs.json"))
	if _, err := n.start("lab"); err == nil {
		t.Fatal("missing credentials accepted")
	}
	n.jobs["lab"] = nodeInstall{Host: "lab", Status: "running"}
	if err := n.saveLocked(); err != nil {
		t.Fatal(err)
	}
	restored := newNodeInstaller(store, credentials, n.path)
	if restored.jobs["lab"].Status != "interrupted" {
		t.Fatal("interruption not recognized")
	}
}

func TestNodeInstallShellSyntax(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(nodeInstallScript())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shell syntax: %s: %v", output, err)
	}
}

func TestNodeInstallRestrictsExistingGatewayd(t *testing.T) {
	script := nodeInstallScript()
	for _, required := range []string{
		"systemctl stop systemd-journal-gatewayd.socket systemd-journal-gatewayd.service",
		"ListenStream=127.0.0.1:19531",
		"[ \"$gateway_listeners\" = '127.0.0.1:19531' ]",
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("gatewayd 접근 제한 누락: %s", required)
		}
	}
}
