package main

import (
	"context"
	_ "embed"
	"fmt"
	"kiki-incident-ai/internal/core"
	"os"
	"regexp"
	"strings"
	"time"
)

//go:embed retire-deleted-migration.mjs
var retireDeletedMigration string

var portalUUID = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

// Permission to review incident evidence does not authorize editing the portal.
// The operator must opt in on this host AND authorize both services.
func portalTarget(i core.Incident, h *core.HostHistory, p automationConfig, now time.Time, allowedHost string) string {
	if allowedHost != "www.terminal-lab.kr" || i.Host != allowedHost || i.NodeID == "" || i.Environment != "" ||
		i.Demo || i.EvidenceLiveDemo || len(i.TaskRefs) > 0 || !p.Enabled || p.Paused || !p.NonSystemd || p.Mode != "autonomous" || !p.policyAuthorized() ||
		h == nil || !h.Scoped || h.User != "user@1002.service" || len(h.Migrations) != 1 || !portalUUID.MatchString(h.Migrations[0]) {
		return ""
	}
	for _, unit := range []string{i.Unit, h.User, "terminal-lab-app", "terminal-lab-postgres", "terminal-lab-app.service", "terminal-lab-postgres.service"} {
		check := i
		check.Unit = unit
		if p.allows(check, now) != nil {
			return ""
		}
	}
	id := h.Migrations[0]
	var first, last time.Time
	count := 0
	for _, e := range i.Evidence {
		if e.Source != h.Source || e.Process != "conmon" || !fullContainer.MatchString(e.Container) || strings.TrimSpace(e.Message) != "[migration] observation deferred "+id {
			continue
		}
		if e.Time.IsZero() || e.Time.After(now) {
			return ""
		}
		if first.IsZero() || e.Time.Before(first) {
			first = e.Time
		}
		if e.Time.After(last) {
			last = e.Time
		}
		count++
	}
	if count < 3 || last.Sub(first) < time.Minute || now.Sub(last) > 3*time.Minute {
		return ""
	}
	return id
}

// At most one attempt per node sweep. A successful command is not proof of
// closure: only later paired probes after the quiet period can close the cause.
func (c *conversationCoordinator) reconcilePortalQueue(ctx context.Context, n core.NodeStatus, p automationConfig, items map[string]core.Incident, history map[string]*core.HostHistory) {
	host := os.Getenv("INCIDENT_AUTO_RETIRE_DELETED_VM_HOST")
	if host == "" {
		return
	}
	for key, h := range history {
		i := items[key]
		id := portalTarget(i, h, p, time.Now(), host)
		if id == "" || h.Source != "ssh-journal:"+n.Address {
			continue
		}
		sub, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		addr, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
		if err != nil || addr != n.Address {
			return
		}
		release, err := c.store.AcquireNodeWork(sub, n.Host, fmt.Sprintf("%s:%d", addr, cred.port()), "retire-deleted-vm")
		if err != nil {
			return
		}
		defer release()
		live, ok := c.store.Get(key)
		policy := c.automation.get()
		if !ok || live.NodeID != n.NodeID || live.Status != i.Status || !live.LastSeen.Equal(i.LastSeen) || len(live.RunbookRuns) != 0 ||
			policy.PolicyVersion != p.PolicyVersion || portalTarget(live, h, policy, time.Now(), host) != id {
			return
		}
		current, active, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
		if err != nil || current != addr || active.port() != cred.port() {
			return
		}
		cmd := obsSSHCommand(sub, observabilityBundle{Address: addr, credential: active}, "podman", "exec", "-i", "terminal-lab-app", "node", "--input-type=module", "-", id, "--apply")
		cmd.Stdin = strings.NewReader(retireDeletedMigration)
		if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != "retired_deleted" {
			return
		}
		return
	}
}
