package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestMonitoringCompletionMessageIsPersistentAndNotClaimedForChecks(t *testing.T) {
	t.Setenv("INCIDENT_OBSERVABILITY_RUNS_FILE", filepath.Join(t.TempDir(), "runs.json"))
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("node-test", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	e := newObservabilityExecutor(store, "root")
	bundle := observabilityBundle{Host: "node-test", Address: "192.0.2.10", Stack: "prometheus", Files: map[string]string{"monitoring.json": `{"metric":"memory_percent"}`}}
	fingerprint := e.put(bundle)
	e.invoke = func(context.Context, observabilityBundle, string, string) ([]byte, error) {
		return []byte("installed"), nil
	}
	check, err := e.run(context.Background(), fingerprint, "shell", "check")
	if err != nil || strings.Contains(check.Message, "구성 완료") {
		t.Fatalf("check %+v %v", check, err)
	}
	run, err := e.run(context.Background(), fingerprint, "shell", "execute")
	if err != nil || run.Message != "node-test 노드에 메모리 모니터링 구성 완료" || run.DataStatus != "unverified" {
		t.Fatalf("run %+v %v", run, err)
	}
	reopened := newObservabilityExecutor(store, "root")
	if len(reopened.runs) != 2 || reopened.runs[1].Message != run.Message {
		t.Fatal("completion record not persisted")
	}
	messages := store.RecentAgentMessages(10)
	if len(messages) != 1 || !strings.Contains(messages[0].Text, run.Message) {
		t.Fatal("collaboration completion missing")
	}
	bundle.Stack = "both"
	fingerprint = e.put(bundle)
	if _, err = e.run(context.Background(), fingerprint, "shell", "check"); err != nil {
		t.Fatal(err)
	}
	e.invoke = func(context.Context, observabilityBundle, string, string) ([]byte, error) {
		return []byte("failed"), errors.New("installation failed")
	}
	run, err = e.run(context.Background(), fingerprint, "shell", "execute")
	if err != nil || run.ExitCode == 0 || strings.Contains(run.Message, "구성 완료") || !strings.Contains(run.Message, "구성 실패") {
		t.Fatalf("failure %+v %v", run, err)
	}
}

func TestObservabilityExecutionRequiresReviewAndRunsOnce(t *testing.T) {
	t.Setenv("INCIDENT_OBSERVABILITY_RUNS_FILE", filepath.Join(t.TempDir(), "runs.json"))
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("rocky-one", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	e := newObservabilityExecutor(store, "root")
	bundle := observabilityBundle{Host: "rocky-one", Address: "192.0.2.10", Stack: "prometheus", Files: map[string]string{"compose.yml": "services: {}\n"}, Playbook: "- hosts: observability\n", Inventory: "[observability]\ntarget ansible_host=192.0.2.10\n"}
	fingerprint := e.put(bundle)
	calls := []string{}
	e.invoke = func(_ context.Context, _ observabilityBundle, engine, mode string) ([]byte, error) {
		calls = append(calls, engine+":"+mode)
		return []byte("verified"), nil
	}
	if _, err := e.run(context.Background(), fingerprint, "shell", "execute"); err == nil {
		t.Fatal("execution without check accepted")
	}
	if _, err := e.run(context.Background(), "wrong", "shell", "check"); err == nil {
		t.Fatal("unknown fingerprint accepted")
	}
	checked, err := e.run(context.Background(), fingerprint, "shell", "check")
	if err != nil || checked.ExitCode != 0 {
		t.Fatalf("check: %+v %v", checked, err)
	}
	executed, err := e.run(context.Background(), fingerprint, "shell", "execute")
	if err != nil || executed.ExitCode != 0 {
		t.Fatalf("execute: %+v %v", executed, err)
	}
	if _, err := e.run(context.Background(), fingerprint, "ansible", "execute"); err == nil {
		t.Fatal("cross-engine repeat accepted")
	}
	if len(calls) != 2 || calls[0] != "shell:check" || calls[1] != "shell:execute" {
		t.Fatalf("calls: %v", calls)
	}
	if data, err := os.ReadFile(e.path); err != nil || !strings.Contains(string(data), `"mode": "execute"`) {
		t.Fatalf("run history not persisted: %v %s", err, data)
	}
	mux := http.NewServeMux()
	e.register(mux)
	r := httptest.NewRequest("GET", "/api/observability/runs", nil)
	r.Header.Set("X-Incident-Token", "viewer")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("non-admin history: %d", w.Code)
	}
}

func TestObservabilityBundleRejectsUnexpectedFiles(t *testing.T) {
	if _, err := obsTar(map[string]string{"../escape": "bad"}); err == nil {
		t.Fatal("unsafe archive name accepted")
	}
}

func TestObservabilityShellArchiveReadableByContainers(t *testing.T) {
	data, err := obsTar(map[string]string{"compose.yml": "services: {}\n", "prometheus.yml": "global: {}\n"})
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Mode&0044 != 0044 {
			t.Fatalf("%s is not readable by container users: %o", header.Name, header.Mode)
		}
	}
}

func TestObservabilityShellUsesConfiguredSSHPort(t *testing.T) {
	content := obsShellScript("192.0.2.10", map[string]string{"compose.yml": "services: {}"}, sshCredential{User: "rocky", Port: 2222})
	if !strings.Contains(content, "ssh -T -o BatchMode=yes -p 2222") || !strings.Contains(content, "rocky@192.0.2.10") {
		t.Fatalf("missing SSH target or port: %s", content)
	}
}
