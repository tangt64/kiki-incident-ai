package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestTriageChildAndHistory(t *testing.T) {
	c, _, _ := sweepFixture(t)
	for _, v := range []string{"one", "one", "two"} {
		_, err := c.store.Ingest(strings.NewReader(`{"_HOSTNAME":"node","_SYSTEMD_UNIT":"user@1002.service","PRIORITY":"3","MESSAGE":"`+v+`.service: Failed with result 'exit-code'."}`), "journal", "node", 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.store.Correlate(); err != nil {
			t.Fatal(err)
		}
	}
	c.store.Ingest(strings.NewReader(`{"_HOSTNAME":"retired","UNIT":"old.service","PRIORITY":"3","MESSAGE":"old.service: Failed with result 'exit-code'."}`), "journal", "retired", 1)
	c.store.Correlate()
	c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", Status: "critical", At: time.Now().UTC()}})
	s := c.sweep.snapshot()
	if s.Archived != 1 || s.Total != 4 || s.Reviewed != 4 {
		t.Fatal(s)
	}
	seen := map[string]bool{}
	for _, i := range c.store.List() {
		if i.Unit != "user@1002.service" {
			continue
		}
		child := core.UserChild(i)
		seen[child] = true
		if i.Status == "resolved" || s.Rows[i.ID].Stage != "review" || restartBarrier(i) == "" {
			t.Fatal(i.ID, s.Rows[i.ID])
		}
	}
	if !seen["one.service"] || !seen["two.service"] {
		t.Fatal(seen)
	}
}
func TestTriageLogrotate(t *testing.T) {
	c, _, i := sweepFixture(t)
	i.Unit = "logrotate.service"
	count := 0
	c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		count++
		switch args[0] {
		case "systemctl":
			return []byte("LoadState=loaded\nActiveState=failed\nResult=exit-code"), nil
		}
		if args[2] == "journalctl" {
			return []byte("duplicate log entry"), nil
		}
		if strings.Join(args, " ") != "sudo -n logrotate -d /etc/logrotate.conf" {
			t.Fatal(args)
		}
		return []byte("error: duplicate log entry"), context.Canceled
	}
	d := c.runbooks.assessResponse(context.Background(), i)
	if count != 3 || d.Need != "investigate" || !strings.Contains(d.Reason, "재현") {
		t.Fatal(count, d)
	}
}

func TestTriagePreservesDiagnostic(t *testing.T) {
	current := "설정 검사에서 duplicate log entry 재현"
	got := holdExplanation(current, "로그 순환 설정 중복", true)
	if !strings.HasPrefix(got, current) || !strings.Contains(got, "반복 금지") {
		t.Fatal(got)
	}
}
