package main

import (
	"context"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Opt-in integration test. No operating application is deployed or reconfigured.
func TestDaybreakCVERealSSHNode(t *testing.T) {
	config := os.Getenv("KIKI_DAYBREAK_SSH_CONFIG")
	if config == "" {
		t.Skip("explicit temporary-node SSH configuration required")
	}
	b, e := os.ReadFile(config)
	if e != nil {
		t.Fatal(e)
	}
	var c struct {
		Host, Address, User, IdentityFile, Stage, Output string
		Port                                             int
	}
	if json.Unmarshal(b, &c) != nil {
		t.Fatal("invalid local test configuration")
	}
	if !regexp.MustCompile(`^/var/tmp/kiki-daybreak-cve-[a-z0-9]+$`).MatchString(c.Stage) {
		t.Fatal("only dedicated validation scratch paths allowed")
	}
	if c.Output == "" {
		t.Fatal("output required")
	}
	if e = os.MkdirAll(c.Output, 0700); e != nil {
		t.Fatal(e)
	}
	store, e := core.Open(filepath.Join(c.Output, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.RegisterNode(c.Host, c.Address); e != nil {
		t.Fatal(e)
	}
	creds := &sshCredentialStore{items: map[string]sshCredential{c.Host: {User: c.User, Port: c.Port}}, keyFiles: map[string]string{c.Host: c.IdentityFile}}
	activities := &agentActivityRegistry{store: store, credentials: creds}
	d, e := openDaybreak(filepath.Join(c.Output, "state.json.daybreak.json"), store, creds, activities)
	if e != nil {
		t.Fatal(e)
	}
	d.disk.Policy.CVEEnabled = true
	missing := false
	d.remote = func(ctx context.Context, address string, cred sshCredential, args ...string) ([]byte, error) {
		if len(args) != 3 || args[0] != "python3" || args[1] != "-c" {
			t.Fatal("unexpected embedded script")
		}
		scanner := c.Stage + "/trivy"
		if missing {
			scanner = c.Stage + "/missing-trivy"
		}
		call := fmt.Sprintf("collect_cves(scanner_path=\"%s\", cache_dir=\"%s/cache\")", scanner, c.Stage)
		script := strings.Replace(args[2], "collect_cves()", call, 1)
		// A transient resource scope protects the production host while reading its package DB.
		command := []string{"sudo", "-n", "systemd-run", "--scope", "--quiet", "-p", "MemoryMax=384M", "-p", "CPUQuota=50%", "--", "nice", "-n", "15", "python3", "-c", script}
		return runLiveDemoRemote(ctx, address, cred, command...)
	}
	node := core.NodeStatus{Host: c.Host, Address: c.Address, Registered: true}
	r := d.scan(context.Background(), node)
	if r.Error != "" || r.CVE == nil || r.CVE.State != "complete" || r.CVE.PackageCount < 1 {
		t.Fatalf("actual SSH scan failed: error=%s cve=%+v", r.Error, r.CVE)
	}
	d.record(r)
	count := len(store.RecentAgentMessages(100))
	d.record(r)
	if len(store.RecentAgentMessages(100)) != count {
		t.Fatal("identical scan repeated alerts")
	}
	missing = true
	failed := d.scan(context.Background(), node)
	if failed.CVE == nil || failed.CVE.State != "unavailable" {
		t.Fatalf("missing scanner not distinguished: %+v", failed)
	}
	d.record(failed)
	missing = false
	again := d.scan(context.Background(), node)
	if again.CVE == nil || again.CVE.State != "complete" {
		t.Fatal("actual rescan failed")
	}
	d.record(again)
	messages := store.RecentAgentMessages(100)
	foundFailure, foundEvidence := false, false
	for _, m := range messages {
		if strings.Contains(m.Text, "미검사·실패를 정상으로 간주하지 않습니다") {
			foundFailure = true
		}
		if strings.Contains(m.Text, "CVE/패키지 조합") {
			foundEvidence = true
		}
	}
	if !foundFailure || !foundEvidence {
		t.Fatal("agent lacks real result or failure notice")
	}
	evidence := map[string]any{"passed": true, "real_ssh": true, "production_app_deployed": false, "first_scan": r, "rescan": again, "failure_state": failed.CVE.State, "messages": messages, "state_path": filepath.Join(c.Output, "state.json"), "alerts_deduplicated": true, "resource_guard": "temporary systemd scope MemoryMax=384M CPUQuota=50%, nice 15"}
	out, _ := json.MarshalIndent(evidence, "", "  ")
	if e = os.WriteFile(filepath.Join(c.Output, "ssh-results.json"), out, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("real SSH scan: %s packages=%d CVE/package pairs=%d; unavailable and actual rescan verified", c.Host, again.CVE.PackageCount, again.CVE.Total)
}
