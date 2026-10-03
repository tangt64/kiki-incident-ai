package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"testing"
	"time"
)

func TestManagedDuplicateRecoveryUsesAutopilotApprovalsAndRecordsExecution(t *testing.T) {
	for _, mode := range []string{"autonomous", "automatic", "observe"} {
		t.Run(mode, func(t *testing.T) {
			c, _, count := autonomyFixture(t, mode)
			c.automation.value.NonSystemd = true
			c.runbooks.automation = c.automation
			c.runbooks.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				return []byte(`{"duplicates":[{"name":"own-prom","restarts":42}]}`), nil
			}
			i, _ := c.store.RecordMonitoringAlert("node", "warning", []core.Evidence{{Time: time.Now(), Source: "prometheus", Message: "cpu_percent: 100"}})
			checks := []core.NodeInspection{{Host: "node", At: time.Now().UTC(), Status: "warning", Metrics: map[string]float64{"cpu_percent": 100}}}
			c.prepareManagedDuplicateRecovery(context.Background(), c.automation.get(), i, checks)
			v, _ := c.store.Get(i.ID)
			if !managedDuplicateIncident(v) {
				t.Fatal("structured diagnosis missing", v)
			}
			if (*count == 1) != (mode == "autonomous") {
				t.Fatal("approval gate bypassed", mode, *count)
			}
			if v.Status == "resolved" {
				t.Fatal("CPU recovery must await two healthy observations")
			}
			tasks := c.store.GeneratedTasks()
			if len(tasks) != 1 || !tasks[0].Executable {
				t.Fatal("generated repair missing", tasks)
			}
			if mode == "autonomous" && len(tasks[0].Runs) != 2 {
				t.Fatal("check/execute history missing", tasks[0])
			}
			c.prepareManagedDuplicateRecovery(context.Background(), c.automation.get(), v, checks)
			if mode == "autonomous" && *count != 1 {
				t.Fatal("repeat execution", *count)
			}
		})
	}
}

func TestManagedDuplicateRecoveryRequiresExtensionAndHighCPU(t *testing.T) {
	for _, extended := range []bool{true, false} {
		c, _, count := autonomyFixture(t, "autonomous")
		c.automation.value.NonSystemd = extended
		c.runbooks.automation = c.automation
		reads := 0
		c.runbooks.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
			reads++
			return []byte(`{"duplicates":[]}`), nil
		}
		i, _ := c.store.RecordMonitoringAlert("node", "warning", []core.Evidence{{Time: time.Now(), Source: "prometheus", Message: "cpu_percent: 100"}})
		checks := []core.NodeInspection{{Host: "node", At: time.Now(), Metrics: map[string]float64{"cpu_percent": 10}}}
		c.prepareManagedDuplicateRecovery(context.Background(), c.automation.get(), i, checks)
		if reads != 0 || *count != 0 {
			t.Fatal("healthy CPU triggered repair")
		}
		checks[0].Metrics["cpu_percent"] = 100
		c.prepareManagedDuplicateRecovery(context.Background(), c.automation.get(), i, checks)
		if (reads == 1) != extended || *count != 0 || len(c.store.GeneratedTasks()) != 0 {
			t.Fatal("unsupported evidence triggered repair")
		}
	}
}
