package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestBackupUnitReceipt(t *testing.T) {
	now := time.Now().Unix()
	child := "terminal-lab-backup-guard.service"
	host := "www.terminal-lab.kr"
	i := core.Incident{Host: host, Unit: "user@1002.service", NodeID: "node", LastSeen: time.Unix(now-2000, 0), Key: host + "|user@1002.service|user-unit|" + child}
	e := core.Evidence{Source: "loki:" + host, Message: child + ": Failed with result 'exit-code'.", Time: i.LastSeen, Severity: "error", EventID: "1"}
	i.Evidence = []core.Evidence{e}
	if backupChild(i, "node") != "" || observedTarget(i).Kind != "" {
		t.Fatal("single legacy line cannot close")
	}
	e.EventID = "2"
	e.Message = child + ": Main process exited, code=exited, status=1/FAILURE"
	i.Evidence = append(i.Evidence, e)
	if backupChild(i, "node") != "scratch" {
		t.Fatal("full pair")
	}
	i.Evidence[1].Source = "loki:other"
	if backupChild(i, "node") != "" {
		t.Fatal("mixed source")
	}
	x := hostSample{At: now, Timers: map[string]int64{"scratch": now - 40}}
	if !backupChecked("scratch", i.LastSeen, x, x) || backupChecked("backup", i.LastSeen, x, x) {
		t.Fatal("job mixup")
	}
	for _, bad := range []int64{0, now - 5000, now - 5, now + 1} {
		y := hostSample{At: now + 5, Timers: map[string]int64{"scratch": bad}}
		if backupChecked("scratch", i.LastSeen, x, y) {
			t.Fatal("changed receipt")
		}
	}
}
func TestMigrationReceipt(t *testing.T) {
	now := time.Now().Unix()
	r := core.CauseReview{Kind: "migration", Domain: "migration", Count: 2, Last: time.Unix(now-2400, 0)}
	h := &core.HostHistory{Migrations: []string{"a", "b"}, Groups: map[string][]core.Evidence{r.Kind: {{}, {}}}}
	x := hostSample{At: now, UserBus: true, Invocation: strings.Repeat("a", 32), Migrations: map[string]int64{"a": now - 40, "b": now - 5}}
	if ok, _ := assessUserDomain(r, h, x, x); !ok {
		t.Fatal("complete receipts")
	}
	for _, bad := range []int64{0, now - 2400, now + 1, now - 2} {
		y := x
		y.Migrations = map[string]int64{"a": now - 40, "b": bad}
		if ok, _ := assessUserDomain(r, h, x, y); ok {
			t.Fatal("mismatched receipts")
		}
	}
	delete(x.Migrations, "a")
	if ok, _ := assessUserDomain(r, h, x, x); ok {
		t.Fatal("missing receipt")
	}
}

func TestPortalRecoveryPolicy(t *testing.T) {
	host := "www.terminal-lab.kr"
	id := "12345678-1234-4567-89ab-123456789012"
	now := time.Now()
	h := &core.HostHistory{Migrations: []string{id}, Scoped: true, Source: "ssh-journal:node", User: "user@1002.service"}
	i := core.Incident{NodeID: "n", Host: host, Unit: h.User}
	for j := 0; j < 3; j++ {
		i.Evidence = append(i.Evidence, core.Evidence{Time: now.Add(-time.Duration(j) * time.Minute), Process: "conmon", Container: strings.Repeat("a", 64), Source: h.Source, Message: "[migration] observation deferred " + id})
	}
	p := automationConfig{Mode: "autonomous", Enabled: true, NonSystemd: true, PolicyApprovedBy: "ops", PolicyApprovedAt: now, PolicyVersion: "v1"}
	if portalTarget(i, h, p, now, host) != id {
		t.Fatal("authorized")
	}
	if portalTarget(i, h, p, now, "") != "" || portalTarget(i, h, p, now.Add(5*time.Minute), host) != "" {
		t.Fatal("missing opt-in or stale incident")
	}
	for _, u := range []string{h.User, "terminal-lab-app", "terminal-lab-postgres"} {
		p.ExcludedServices = []string{u}
		if portalTarget(i, h, p, now, host) != "" {
			t.Fatal("excluded service")
		}
	}
	p.ExcludedServices = nil
	h.Migrations = []string{"malformed;cmd"}
	if portalTarget(i, h, p, now, host) != "" {
		t.Fatal("untrusted id")
	}
}
