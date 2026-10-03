package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAutomaticRepairRechecksBeforeOneRetry(t *testing.T) {
	calls := []string{}
	repairs := 0
	out, err, steps := automaticExecution(context.Background(), "execute", func(mode string) ([]byte, error) {
		calls = append(calls, mode)
		if len(calls) == 1 {
			return []byte("Unable to change directory: No such file or directory"), errors.New("exit 2")
		}
		return []byte("ok"), nil
	}, func(class string) (string, error) {
		repairs++
		if class != "artifact" {
			t.Fatal(class)
		}
		return "regenerate", nil
	})
	if err != nil || strings.Join(calls, ",") != "execute,check,execute" || repairs != 1 || len(steps) != 4 || !strings.Contains(string(out), "자동 재실행") {
		t.Fatalf("%v %v %v %s", calls, steps, err, out)
	}
}

func TestAutomaticRepairPersistsMonitoringCorrections(t *testing.T) {
	t.Setenv("INCIDENT_OBSERVABILITY_RUNS_FILE", filepath.Join(t.TempDir(), "runs.json"))
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("node-test", "192.0.2.3"); err != nil {
		t.Fatal(err)
	}
	e := newObservabilityExecutor(store, "root")
	b := observabilityBundle{Host: "node-test", Address: "192.0.2.3", Stack: "prometheus", Files: map[string]string{"monitoring.json": `{"metric":"memory_percent"}`, "apply.py": managedMonitoringApply}}
	fp := e.put(b)
	executions := 0
	e.invoke = func(_ context.Context, _ observabilityBundle, engine, mode string) ([]byte, error) {
		if mode == "execute" {
			executions++
			if executions == 1 {
				return []byte("Unable to change directory: No such file or directory"), errors.New("exit 2")
			}
		}
		return []byte("ok"), nil
	}
	if _, err = e.run(context.Background(), fp, "ansible", "check"); err != nil {
		t.Fatal(err)
	}
	run, err := e.run(context.Background(), fp, "ansible", "execute")
	if err != nil || run.ExitCode != 0 || executions != 2 || len(run.AutomaticRepair) != 4 {
		t.Fatalf("%+v %v", run, err)
	}
	reopened := newObservabilityExecutor(store, "root")
	if len(reopened.runs[1].AutomaticRepair) != 4 {
		t.Fatal("correction record lost")
	}
	if _, err = e.run(context.Background(), fp, "ansible", "execute"); err == nil {
		t.Fatal("additional public execution accepted")
	}
}

func TestAutomaticRepairStopsForAuthenticationAndUnknownFailures(t *testing.T) {
	for _, message := range []string{"Permission denied", "Host key verification failed", "unrecognized provider failure", "unmanaged port conflict"} {
		calls := 0
		_, err, steps := automaticExecution(context.Background(), "execute", func(string) ([]byte, error) { calls++; return []byte(message), errors.New("failure") }, func(string) (string, error) { t.Fatal("must not repair", message); return "", nil })
		if err == nil || calls != 1 || len(steps) != 2 {
			t.Fatalf("%s %v", message, steps)
		}
	}
}

func TestAutomaticRepairFailedCheckAndRepeatedFailureAreBounded(t *testing.T) {
	for _, failedCheck := range []bool{true, false} {
		calls := 0
		_, err, _ := automaticExecution(context.Background(), "execute", func(mode string) ([]byte, error) {
			calls++
			if mode == "check" && !failedCheck {
				return nil, nil
			}
			return []byte("connection refused"), errors.New("connection refused")
		}, func(string) (string, error) { return "retry connection", nil })
		want := 3
		if failedCheck {
			want = 2
		}
		if err == nil || calls != want {
			t.Fatalf("calls %d want %d err %v", calls, want, err)
		}
	}
}

func TestMonitoringVerificationRejectsMissingRulesAndStaleSamples(t *testing.T) {
	now := time.Now()
	raw := func(x any) json.RawMessage { b, _ := json.Marshal(x); return b }
	number := func(v any) json.RawMessage {
		return raw(map[string]any{"data": map[string]any{"result": []any{map[string]any{"value": []any{now.Unix(), v}}}}})
	}
	sources := map[string]json.RawMessage{"up": number("1"), "memory_percent": number("42"), "last_sample": number("0"), "rules": json.RawMessage(`{"data":{"groups":[{"rules":[{"name":"KikiNodeThreshold","query":"x > 90","health":"ok","labels":{"kiki_host":"node-1"}}]}]}}`)}
	state, _, err := verifyMonitoringSources("prometheus", "node-1", "memory_percent", "x>90", sources, now)
	if err != nil || state != "waiting" {
		t.Fatalf("stale %s %v", state, err)
	}
	// A fresh number is a string in the Prometheus wire format.
	sources["last_sample"] = number(strconv.FormatInt(now.Unix(), 10))
	state, _, err = verifyMonitoringSources("prometheus", "node-1", "memory_percent", "x>90", sources, now)
	if err != nil || state != "ready" {
		t.Fatalf("fresh %s %v", state, err)
	}
	state, _, err = verifyMonitoringSources("prometheus", "node-1", "memory_percent", "x>80", sources, now)
	if err == nil || state != "failed" {
		t.Fatal("unapplied rule accepted")
	}
	sources["logs"] = json.RawMessage(`{"data":{"result":[]}}`)
	state, _, err = verifyMonitoringSources("both", "node-1", "memory_percent", "x>90", sources, now)
	if err != nil || state != "waiting" {
		t.Fatal("empty Loki marked ready")
	}
}
