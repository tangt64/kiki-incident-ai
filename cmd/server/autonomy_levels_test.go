package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func autonomyFixture(t *testing.T, mode string) (*conversationCoordinator, string, *int) {
	t.Helper()
	store, e := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if e != nil {
		t.Fatal(e)
	}
	store.RegisterNode("node", "127.0.0.1")
	store.Ingest(strings.NewReader(`{"_HOSTNAME":"node","UNIT":"app.service","PRIORITY":"3","MESSAGE":"app.service: Failed with result 'exit-code'."}`), "journal", "node", 1)
	store.Correlate()
	id := store.List()[0].ID
	runner := newRunbookService(store)
	runner.execution = true
	count := new(int)
	runner.invoke = func(_ context.Context, _ core.Incident, step string) ([]byte, error) {
		if step == "list" {
			return []byte("    hosts (1):\n      node\n"), nil
		}
		if step == "execute" {
			*count++
		}
		return []byte("ok"), nil
	}
	runner.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		text := strings.Join(args, " ")
		if strings.Contains(text, "LoadState,") {
			return []byte("LoadState=loaded\nActiveState=failed\nResult=exit-code\nType=simple\n"), nil
		}
		if strings.Contains(text, "--property=ActiveState") {
			return []byte("active\n"), nil
		}
		return []byte("journal evidence"), nil
	}
	policy := &automationSettings{path: filepath.Join(t.TempDir(), "policy.json"), value: automationConfig{Enabled: true, Mode: mode, PolicyVersion: "v1", PolicyApprovedBy: "admin-user", PolicyApprovedAt: time.Now().UTC()}}
	return &conversationCoordinator{store: store, runbooks: runner, automation: policy, autopilot: &autopilotRuntime{}}, id, count
}
func TestAutonomyHighProcessesOpenIncidentAndVerifiesRecovery(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}}
	c.round(context.Background(), "test", checks)
	v, _ := c.store.Get(id)
	if *count != 1 || v.Status != "resolved" || v.AutopilotPolicyVersion != "v1" {
		t.Fatalf("execute=%d status=%s policy=%s", *count, v.Status, v.AutopilotPolicyVersion)
	}
	tasks := c.store.GeneratedTasks()
	if len(tasks) != 1 || tasks[0].Verification == nil || !tasks[0].Verification.Recovered || len(tasks[0].Runs) != 2 {
		t.Fatalf("task outcome missing: %+v", tasks)
	}
	c.round(context.Background(), "test", checks)
	if *count != 1 {
		t.Fatal("resolved incident repeated")
	}
}
func TestAutonomyLowAndMediumApprovalBoundaries(t *testing.T) {
	for _, mode := range []string{"observe", "automatic"} {
		t.Run(mode, func(t *testing.T) {
			c, id, count := autonomyFixture(t, mode)
			checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}}
			c.round(context.Background(), "test", checks)
			if *count != 0 {
				t.Fatal("unapproved work executed")
			}
			v, _ := c.store.Get(id)
			if v.Status != "analyzed" || len(c.store.GeneratedTasks()) != 1 {
				t.Fatal("analysis and artifact missing")
			}
			if mode == "automatic" {
				c.store.Approve(id, "operator")
				c.round(context.Background(), "test", checks)
				if *count != 1 {
					t.Fatal("single user approval did not enable recovery")
				}
			}
		})
	}
}
func TestAutonomyHighRequiresPolicyAndHonorsExclusions(t *testing.T) {
	for _, change := range []func(*automationConfig){func(p *automationConfig) { p.PolicyVersion = "" }, func(p *automationConfig) { p.Paused = true }, func(p *automationConfig) { p.ExcludedServices = []string{"app.service"} }, func(p *automationConfig) { p.Hosts = []string{"other"} }} {
		c, _, count := autonomyFixture(t, "autonomous")
		change(&c.automation.value)
		c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
		if *count != 0 {
			t.Fatal("policy gate bypassed")
		}
	}
}
func TestAutonomyHighDoesNotClaimRecoveryAfterVerificationFailure(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	base := c.runbooks.taskRemote
	c.runbooks.taskRemote = func(ctx context.Context, a string, cred sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "--property=ActiveState") {
			return []byte("failed\n"), nil
		}
		return base(ctx, a, cred, args...)
	}
	c.round(context.Background(), "test", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
	v, _ := c.store.Get(id)
	if *count != 1 || v.Status == "resolved" {
		t.Fatal("command success marked as recovery")
	}
	task := c.store.GeneratedTasks()[0]
	if task.Verification == nil || task.Verification.Recovered {
		t.Fatal("failed verification missing")
	}
}
func TestAutonomyDowngradeRequiresNewHumanApproval(t *testing.T) {
	c, id, count := autonomyFixture(t, "autonomous")
	checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}}
	c.prepareRecovery(context.Background(), checks)
	v, _ := c.store.Get(id)
	if !v.AutopilotApproved {
		t.Fatal("policy-only approval not identified")
	}
	c.automation.value.Mode = "automatic"
	c.automation.value.PolicyVersion = "v2"
	c.round(context.Background(), "test", checks)
	if *count != 0 {
		t.Fatal("old policy approval satisfied human approval")
	}
	if err := c.store.Approve(id, "human-operator"); err != nil {
		t.Fatal(err)
	}
	c.round(context.Background(), "test", checks)
	if *count != 1 {
		t.Fatal("new human approval did not work")
	}
}
