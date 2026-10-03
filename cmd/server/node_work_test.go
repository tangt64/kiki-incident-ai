package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func containerFixture(t *testing.T, mode string) (*conversationCoordinator, string, *int) {
	c, _, count := autonomyFixture(t, mode)
	s, err := core.Open(filepath.Join(t.TempDir(), "containers.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.RegisterNode("node", "127.0.0.1")
	unit := "libpod-conmon-" + strings.Repeat("a", 64) + ".scope"
	s.Ingest(strings.NewReader(`{"_HOSTNAME":"node","UNIT":"`+unit+`","PRIORITY":"3","MESSAGE":"Container failed with exit code 42"}`), "journal", "node", 1)
	s.Correlate()
	c.store = s
	c.runbooks.store = s
	c.runbooks.automation = c.automation
	c.automation.value.NonSystemd = true
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		text := strings.Join(args, " ")
		if strings.Contains(text, "inspect") {
			if *count > 0 {
				if strings.Contains(text, "ExitCode") {
					return []byte("running 0"), nil
				}
				return []byte("running"), nil
			}
			return []byte("exited 42"), nil
		}
		return []byte("journal evidence"), nil
	}
	return c, s.List()[0].ID, count
}
func TestAutonomousContainerStartsOnceAndVerifies(t *testing.T) {
	c, id, count := containerFixture(t, "autonomous")
	checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}}
	c.round(context.Background(), "test", checks)
	v, _ := c.store.Get(id)
	if *count != 1 || v.Status != "resolved" {
		t.Fatalf("executions=%d status=%s decision=%+v", *count, v.Status, v.ResponseDecision)
	}
	c.round(context.Background(), "test", checks)
	if *count != 1 {
		t.Fatal("repeated repair")
	}
	w := c.nodeWork(nil)
	if len(w) != 1 || w[0].Active || w[0].LastResult != "복구 검증 완료" {
		t.Fatalf("work=%+v", w)
	}
}
func TestContainerScopeAndApprovalBoundaries(t *testing.T) {
	for _, mode := range []string{"observe", "automatic"} {
		c, _, count := containerFixture(t, mode)
		c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
		if *count != 0 {
			t.Fatalf("%s ran unapproved", mode)
		}
	}
	c, _, count := containerFixture(t, "autonomous")
	c.automation.value.NonSystemd = false
	c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
	if *count != 0 {
		t.Fatal("disabled scope executed")
	}
}
func TestNodeWorkActiveExecutionAndBoundedHistory(t *testing.T) {
	c, id, _ := autonomyFixture(t, "observe")
	start := time.Now().UTC()
	w := c.nodeWork([]core.AgentExecution{{Host: "node", IncidentID: id, Engine: "ansible", Mode: "execute", State: "running", StartedAt: start}})
	if len(w) != 1 || !w[0].Active || w[0].Stage != "executing" || w[0].Role != "executor" || w[0].IncidentID != id {
		t.Fatalf("work=%+v", w)
	}
}

func TestContainerInvalidObservationNeverExecutes(t *testing.T) {
	for _, out := range []string{"exited abc", "exited -1", "exited 0", "running 0"} {
		t.Run(out, func(t *testing.T) {
			c, _, count := containerFixture(t, "autonomous")
			c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, _ ...string) ([]byte, error) {
				return []byte(out), nil
			}
			c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
			if *count != 0 {
				t.Fatal("invalid or healthy container started")
			}
		})
	}
}
func TestContainerSuccessfulCommandWithoutRecoveryIsNotResolved(t *testing.T) {
	c, id, count := containerFixture(t, "autonomous")
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "ExitCode") {
			return []byte("exited 42"), nil
		}
		return []byte("exited"), nil
	}
	c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
	v, _ := c.store.Get(id)
	if *count != 1 || v.Status == "resolved" {
		t.Fatalf("count=%d status=%s", *count, v.Status)
	}
}
