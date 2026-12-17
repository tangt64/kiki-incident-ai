package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestNewSystemdObservationFlowsThroughAutopilotRepair(t *testing.T) {
	c, _, count := autonomyFixture(t, "autonomous")
	i, err := c.store.RecordServiceFailure("node", "new.service", core.Evidence{Time: time.Now().UTC(), Source: "systemd", Message: "실패한 서비스: new.service loaded failed failed"})
	if err != nil {
		t.Fatal(err)
	}
	c.round(context.Background(), "scheduled", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
	c.round(context.Background(), "scheduled", []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "critical"}})
	v, _ := c.store.Get(i.ID)
	if *count < 1 || v.Status != "resolved" || v.Unit != "new.service" {
		t.Fatalf("unit observation not repaired: %+v %d", v, *count)
	}
}

func TestPastRuntimeFailureRequiresTwoPositiveChecksWithoutRestart(t *testing.T) {
	for _, second := range []string{"active", "failed", "missing"} {
		t.Run(second, func(t *testing.T) {
			c, id, count := autonomyFixture(t, "autonomous")
			reads := 0
			c.runbooks.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				reads++
				if reads == 2 && second == "missing" {
					return nil, errors.New("SSH lost")
				}
				state := "active"
				if reads == 2 {
					state = second
				}
				return []byte("LoadState=loaded\nActiveState=" + state + "\nResult=success\nType=simple\n"), nil
			}
			i, _ := c.store.Get(id)
			first := c.runbooks.assessResponse(context.Background(), i)
			c.revalidatePastIncident(context.Background(), i, first)
			v, _ := c.store.Get(id)
			if (v.Status == "resolved") != (second == "active") || *count != 0 || len(v.RunbookRuns) != 0 {
				t.Fatalf("false resolution or restart: %s %+v", second, v)
			}
		})
	}
}

func TestCPUReviewCreatesInspectionOnlyArtifactAndNoRepair(t *testing.T) {
	c, _, count := autonomyFixture(t, "autonomous")
	i, _ := c.store.RecordMonitoringAlert("node", "warning", []core.Evidence{{Time: time.Now(), Source: "prometheus", Message: "cpu_percent: 100"}})
	checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Metrics: map[string]float64{"cpu_percent": 100}, Evidence: []core.Evidence{{Source: "cpu-inspection", Message: "PID 42 · worker · 소속 서비스 app.service"}}}}
	c.prepareResourceReview(i, checks)
	c.prepareResourceReview(i, checks)
	v, _ := c.store.Get(i.ID)
	tasks := c.store.GeneratedTasks()
	if v.Status != "analyzed" || v.ResponseDecision.Source != "ssh-procfs" || len(tasks) != 1 || tasks[0].Executable || *count != 0 || strings.Contains(tasks[0].Code, "kill") {
		t.Fatal(v, tasks)
	}
}

func TestDiskReviewProducesDiagnosisWithoutDeletingOrRestarting(t *testing.T) {
	for _, source := range []string{"procfs", "prometheus"} {
		t.Run(source, func(t *testing.T) {
			c, _, count := autonomyFixture(t, "autonomous")
			i, _ := c.store.RecordMonitoringAlert("node", "warning", []core.Evidence{{Time: time.Now(), Source: source, Message: "disk_percent: 93"}})
			c.prepareResourceReview(i, []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Metrics: map[string]float64{"disk_percent": 93}, Evidence: []core.Evidence{{Source: source, Message: "root filesystem 93%"}}}})
			v, _ := c.store.Get(i.ID)
			tasks := c.store.GeneratedTasks()
			if v.Status != "analyzed" || v.ResponseDecision == nil || v.ResponseDecision.Need != "investigate" || !strings.Contains(v.Diagnosis, "디스크") || len(tasks) != 1 || tasks[0].Executable || *count != 0 || strings.Contains(tasks[0].Code, "rm ") {
				t.Fatal(v, tasks)
			}
			if source == "prometheus" && v.ResponseDecision.Source != "metrics" {
				t.Fatal("metric evidence mislabeled as SSH")
			}
		})
	}
}

func TestRotationProofSweep(t *testing.T) {
	for _, scenario := range []string{"verified", "stale", "bad-config", "other-error", "failed-exit", "missing-time", "ssh-error"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			c, _, count := autonomyFixture(t, "autonomous")
			c.sweep = &recoverySweep{ctx: context.Background()}
			now := time.Now().UTC()
			msg := "실패한 서비스: logrotate.service failed with result; duplicate log entry"
			if scenario == "other-error" {
				msg += "; no space left on device"
			}
			i, err := c.store.RecordServiceFailure("node", "logrotate.service", core.Evidence{Time: now.Add(-time.Minute), Source: "systemd", Message: msg})
			if err != nil || restartBarrier(i) == "" {
				t.Fatal("restart must stay blocked", err)
			}
			reads := 0
			c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
				cmd := strings.Join(args, " ")
				switch {
				case cmd == "sudo -n logrotate -d /etc/logrotate.conf":
					if scenario == "ssh-error" {
						return nil, errors.New("ssh")
					}
					out := "reading config file /etc/logrotate.conf"
					if scenario == "bad-config" {
						out += "\nerror: duplicate log entry"
					}
					return []byte(out), nil
				case strings.HasPrefix(cmd, "systemctl show app.service"):
					return nil, errors.New("unrelated")
				case strings.HasPrefix(cmd, "systemctl show logrotate.service"):
					reads++
				case strings.HasPrefix(cmd, "env LC_ALL=C TZ=UTC systemctl show logrotate.service"):
				default:
					t.Fatalf("unexpected command %s", cmd)
				}
				start := now.Add(-10 * time.Second)
				if scenario == "stale" {
					start = now.Add(-2 * time.Minute)
				}
				const layout = "Mon 2006-01-02 15:04:05 UTC"
				data := "LoadState=loaded\nActiveState=inactive\nType=oneshot\nResult=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=123\nExecMainStartTimestamp=" + start.Format(layout)
				if scenario != "missing-time" {
					data += "\nExecMainExitTimestamp=" + now.Format(layout)
				}
				if scenario == "failed-exit" {
					data = strings.Replace(data, "Status=0", "Status=1", 1)
				}
				return []byte(data), nil
			}
			c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", Status: "critical", At: now}})
			live, _ := c.store.Get(i.ID)
			if (live.Status == "resolved") != (scenario == "verified") || *count != 0 || (scenario == "verified" && (reads != 2 || live.VerifiedAt == nil)) {
				t.Fatal(live.Status, reads, c.sweep.snapshot().Rows[i.ID])
			}
		})
	}
}
