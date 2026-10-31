package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"testing"
	"time"
)

func TestAutopilotPolicyScopeAndWindow(t *testing.T) {
	i := core.Incident{Host: "node-1", Unit: "sshd.service"}
	now := time.Date(2026, 10, 2, 13, 0, 0, 0, time.UTC) // 22:00 KST
	for _, tc := range []struct {
		name    string
		policy  automationConfig
		allowed bool
	}{
		{"default compatibility", automationConfig{}, true},
		{"paused", automationConfig{Paused: true}, false},
		{"observe", automationConfig{Mode: "observe"}, false},
		{"wrong host", automationConfig{Hosts: []string{"node-2"}}, false},
		{"host allowed", automationConfig{Hosts: []string{"node-1"}}, true},
		{"service excluded", automationConfig{ExcludedServices: []string{"sshd.service"}}, false},
		{"overnight", automationConfig{StartHour: 21, EndHour: 6}, true},
		{"outside day window", automationConfig{StartHour: 9, EndHour: 18}, false},
		{"end excluded", automationConfig{StartHour: 21, EndHour: 22}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.policy.allows(i, now) == nil) != tc.allowed {
				t.Fatal("incorrect policy decision")
			}
		})
	}
}
func TestAutopilotStopCancelsAndPersists(t *testing.T) {
	s := &automationSettings{path: filepath.Join(t.TempDir(), "policy.json"), value: automationConfig{Enabled: true, Mode: "automatic"}}
	runtime := &autopilotRuntime{}
	ctx, finish, err := runtime.begin(context.Background(), "node-1", s)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if _, _, err := runtime.begin(context.Background(), "node-1", s); err == nil {
		t.Fatal("duplicate node execution allowed")
	}
	v := s.get()
	v.Paused = true
	if err := runtime.stop(s, v); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled {
		t.Fatal("active work not canceled")
	}
	reopened, err := openAutomationSettings(s.path)
	if err != nil || !reopened.get().Paused {
		t.Fatal("stop did not survive restart", err)
	}
	if _, _, err := runtime.begin(context.Background(), "node-2", s); err == nil {
		t.Fatal("new work allowed after stop")
	}
}
func TestAutopilotRejectInvalidPolicy(t *testing.T) {
	s := &automationSettings{path: filepath.Join(t.TempDir(), "policy.json")}
	for _, p := range []automationConfig{{Mode: "unrestricted"}, {StartHour: 24}, {EndHour: -1}} {
		if s.save(p) == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}

func TestAutopilotActivityUsesActualLifecycle(t *testing.T) {
	s := &automationSettings{value: automationConfig{Enabled: true}}
	runtime := &autopilotRuntime{}
	_, finish, err := runtime.begin(context.Background(), "node", s)
	if err != nil {
		t.Fatal(err)
	}
	runtime.stage("node", "svc.service", "inc", "실행 전 점검")
	active := runtime.status()
	if len(active) != 1 || active[0].Unit != "svc.service" || active[0].Stage != "실행 전 점검" {
		t.Fatal("wrong active target", active)
	}
	finish()
	if len(runtime.status()) != 0 {
		t.Fatal("finished work shown as active")
	}
}
