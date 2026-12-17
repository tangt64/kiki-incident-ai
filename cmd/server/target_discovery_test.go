package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestTargetSignals(t *testing.T) {
	for _, v := range []struct{ msg, want string }{
		{"a password is required ; COMMAND=/usr/bin/systemctl start sshd.service", "sudo 권한 인증 실패"},
		{"error: unix_listener: cannot bind to path /private", "UNIX 소켓 바인딩 실패"},
		{"password check failed for user (private)", "계정 인증 실패"},
		{"SELinux: mount invalid. Same superblock cgroup2", "SELinux 마운트 충돌 (cgroup2)"},
		{"dnf-makecache.service: Main process exited, status=1", "dnf-makecache.service"},
		{"x.service; touch /tmp/test", "원인 미확정"},
	} {
		got, _ := targetSignals(core.Incident{Evidence: []core.Evidence{{Message: v.msg}}})
		if got != v.want {
			t.Fatal(got)
		}
	}
}
func TestDiscoveryBatch(t *testing.T) {
	c, _, count := autonomyFixture(t, "autonomous")
	c.sweep = &recoverySweep{ctx: context.Background()}
	c.automation.value.NonSystemd = true
	for _, unit := range []string{"session-40.scope", "init.scope"} {
		c.store.Ingest(strings.NewReader(`{"_HOSTNAME":"node","_SYSTEMD_UNIT":"`+unit+`","PRIORITY":"3","MESSAGE":"error: unix_listener: cannot bind to path /private"}`), "journal", "node", 1)
		c.store.Correlate()
	}
	probes := 0
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if args[0] == "systemctl" {
			return []byte("LoadState=loaded\nActiveState=inactive\nType=simple"), nil
		}
		probes++
		if strings.Join(args[:5], " ") != "sudo -n python3 -I -c" {
			t.Fatal("unexpected command")
		}
		data, err := base64.StdEncoding.DecodeString(args[6])
		var qs []targetQuery
		if err != nil || json.Unmarshal(data, &qs) != nil || len(qs) != 3 || strings.Contains(string(data), "private") {
			t.Fatalf("bad batch %d", len(qs))
		}
		return json.Marshal([]targetFacts{{Detail: "검증된 상태 대조", Journal: true, Matches: 1, Comm: []string{"worker"}, Processes: []string{"a.service"}, Deps: []string{"b.service"}}, {Containers: []string{"app"}}, {States: []string{"app.service=active"}}})
	}
	c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", Status: "critical", At: time.Now().UTC()}})
	s := c.sweep.snapshot()
	found := 0
	detailed := 0
	for _, r := range s.Rows {
		if strings.Contains(r.Reason, "기능 검사 · 검증된 상태 대조") {
			detailed++
		}
		if strings.Contains(r.Reason, "검토 전용") && r.Stage == "review" {
			found++
		}
	}
	if detailed != 1 || found != 2 || probes != 1 || *count != 0 || s.Closed != 0 {
		t.Fatal(found, probes, s.Rows)
	}
}
