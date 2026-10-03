package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepairFirstPersists(t *testing.T) {
	s := &automationSettings{path: filepath.Join(t.TempDir(), "policy.json")}
	if err := s.save(automationConfig{Mode: "repair_first", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	opened, err := openAutomationSettings(s.path)
	if err != nil || opened.get().Mode != "repair_first" {
		t.Fatal("priority mode not persisted", err)
	}
}
func TestRepairFirstExecutesEligibleBeforeLLM(t *testing.T) {
	c, ready, blocked := autoReadyFixture(t)
	c.automation.value.Mode = "repair_first"
	// A critical blocked incident must never displace an eligible repair.
	if _, err := c.store.Ingest(strings.NewReader(`{"_HOSTNAME":"node","UNIT":"blocked.service","PRIORITY":"2","MESSAGE":"blocked.service: Failed with result 'exit-code'. configuration error"}`+"\n"), "journal", "node", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.Correlate(); err != nil {
		t.Fatal(err)
	}
	llmCalls, executions := 0, 0
	c.respond = func(context.Context, string, string, string) (string, error) { llmCalls++; return "review", nil }
	c.runbooks.invoke = func(_ context.Context, i core.Incident, mode string) ([]byte, error) {
		if i.ID == blocked.ID {
			t.Fatal("blocked incident executed")
		}
		if mode == "list" {
			return []byte("    hosts (1):\n      node\n"), nil
		}
		if mode == "execute" {
			executions++
		}
		return []byte("ok"), nil
	}
	inspections := c.store.Inspections("node", 1)
	selected, _ := c.repairCandidate(inspections)
	if selected.ID != ready.ID {
		t.Fatal("critical blocked incident displaced eligible work")
	}
	c.round(context.Background(), "test", inspections)
	if executions != 1 || llmCalls != 0 {
		t.Fatalf("execute=%d LLM=%d", executions, llmCalls)
	}
	v, _ := c.store.Get(ready.ID)
	p, _ := remediationFor(v, c.runbooks)
	if c.audit(v, p, inspections) == nil {
		t.Fatal("repeat execution was allowed")
	}
	c.automation.value.Paused = true
	if c.audit(v, p, inspections) == nil {
		t.Fatal("pause bypassed")
	}
}
func TestRepairFirstSelectsCriticalEligibleIncident(t *testing.T) {
	c, _, _ := autoReadyFixture(t)
	c.automation.value.Mode = "repair_first"
	line := `{"_HOSTNAME":"node","UNIT":"critical.service","PRIORITY":"2","MESSAGE":"critical.service: Failed with result 'exit-code'."}` + "\n"
	if _, err := c.store.Ingest(strings.NewReader(line), "journal", "node", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.Correlate(); err != nil {
		t.Fatal(err)
	}
	var critical core.Incident
	for _, v := range c.store.List() {
		if v.Unit == "critical.service" {
			critical = v
		}
	}
	if _, err := c.store.Diagnose(critical.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.store.Approve(critical.ID, "engineer"); err != nil {
		t.Fatal(err)
	}
	critical, _ = c.store.Get(critical.ID)
	p, err := remediationFor(critical, c.runbooks)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := c.runbooks.inventoryFor(critical)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.AuthorizeAutoRemediation(critical.ID, playbookFingerprint([]byte(p.RepairPlaybook), inv), "admin"); err != nil {
		t.Fatal(err)
	}
	selected, _ := c.repairCandidate(c.store.Inspections("node", 1))
	if selected.ID != critical.ID {
		t.Fatal("critical eligible repair not prioritized")
	}
	decisions, _ := c.readiness(nil)
	if len(decisions) == 0 || decisions[0].ID != critical.ID {
		t.Fatal("UI queue differs from execution priority")
	}
}
