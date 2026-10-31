package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func exampleProfile() core.ServiceProfile {
	return core.ServiceProfile{ID: "web", Name: "Generic web", Version: "v1", Resource: core.ResourceRef{Host: "node", Kind: "podman-container", Name: "same-name", Owner: "alice", Mode: "rootless"}}
}
func snapshot(now time.Time) PodmanSnapshot {
	return PodmanSnapshot{Owner: "alice", UID: 1001, Rootless: true, RuntimeVerified: true, ContainerID: strings.Repeat("a", 64), Name: "same-name", Status: "running", StartedAt: now.Add(-time.Hour)}
}

func TestPodmanObservationStatesAndFunctionalCoverage(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name            string
		edit            func(*core.ServiceProfile, *PodmanSnapshot)
		state, function string
	}{
		{"running without application check", func(*core.ServiceProfile, *PodmanSnapshot) {}, "normal", "not_configured"},
		{"fresh health", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.HealthConfigured = true
			s.HealthStatus = "healthy"
			s.HealthCheckedAt = now
		}, "normal", "passed"},
		{"unhealthy", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.HealthConfigured = true
			s.HealthStatus = "unhealthy"
			s.HealthCheckedAt = now
		}, "unhealthy", "failed"},
		{"stale health", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.HealthConfigured = true
			s.HealthStatus = "healthy"
			s.HealthCheckedAt = now.Add(-time.Hour)
		}, "unknown", "unknown"},
		{"health missing", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			p.Checks = []core.ServiceCheck{{Kind: "runtime-health", From: "node"}}
		}, "unknown", "unknown"},
		{"health predates current start", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.StartedAt = now.Add(-time.Minute)
			s.HealthConfigured = true
			s.HealthStatus = "healthy"
			s.HealthCheckedAt = now.Add(-2 * time.Minute)
		}, "unknown", "unknown"},
		{"health timestamp missing", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.HealthConfigured = true; s.HealthStatus = "healthy" }, "unknown", "unknown"},
		{"health timestamp future", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.HealthConfigured = true
			s.HealthStatus = "healthy"
			s.HealthCheckedAt = now.Add(time.Hour)
		}, "unknown", "unknown"},
		{"startup grace", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			s.StartedAt = now.Add(-time.Second)
			s.HealthConfigured = true
			s.HealthStatus = "unhealthy"
			s.HealthCheckedAt = now
		}, "starting", "failed"},
		{"unexpected stopped", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Status = "exited" }, "stopped", "skipped"},
		{"intentional stop", func(p *core.ServiceProfile, s *PodmanSnapshot) { p.ExpectedState = "stopped"; s.Status = "exited" }, "normal", "skipped"},
		{"missing", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Missing = true }, "missing", "skipped"},
		{"lookup error", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Error = "permission denied secret" }, "unknown", "unknown"},
		{"wrong runtime", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Rootless = false }, "unknown", "unknown"},
		{"wrong owner", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Owner = "bob" }, "unknown", "unknown"},
		{"wrong UID", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.UID = 0 }, "unknown", "unknown"},
		{"different container", func(p *core.ServiceProfile, s *PodmanSnapshot) { s.Name = "other" }, "unknown", "unknown"},
		{"rootful", func(p *core.ServiceProfile, s *PodmanSnapshot) {
			p.Resource.Mode = "rootful"
			p.Resource.Owner = "root"
			s.Rootless = false
			s.UID = 0
			s.Owner = "root"
		}, "normal", "not_configured"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			p, s := exampleProfile(), snapshot(now)
			tt.edit(&p, &s)
			called := 0
			o := PodmanObserver{Now: func() time.Time { return now }, Read: func(context.Context, core.ServiceProfile) (PodmanSnapshot, error) { return s, nil }, Probe: func(context.Context, core.ServiceCheck) core.ServiceCheckResult {
				called++
				return core.ServiceCheckResult{State: "passed"}
			}}
			v, err := o.Observe(context.Background(), p)
			if err != nil || v.State != tt.state || v.FunctionalState != tt.function {
				t.Fatal(v, err)
			}
			if strings.Contains(v.Error, "secret") {
				t.Fatal("raw runtime errors were exposed")
			}
			if called != 0 {
				t.Fatal("unconfigured functional probe executed")
			}
		})
	}
}
func TestPodmanFunctionalProbesRespectViewpointAndSkipStoppedContainers(t *testing.T) {
	now := time.Now().UTC()
	p, s := exampleProfile(), snapshot(now)
	p.Checks = []core.ServiceCheck{{Kind: "http", From: "node", Address: "http://127.0.0.1/health"}, {Kind: "tcp", From: "controller", Address: "127.0.0.1:1234"}}
	s.NodeChecks = []IndexedCheck{{Index: 0, Result: core.ServiceCheckResult{State: "failed", HTTPStatus: 503}}}
	calls := 0
	o := PodmanObserver{Read: func(context.Context, core.ServiceProfile) (PodmanSnapshot, error) { return s, nil }, Probe: func(_ context.Context, c core.ServiceCheck) core.ServiceCheckResult {
		calls++
		if c.From != "controller" {
			t.Fatal("node probe ran on controller")
		}
		return core.ServiceCheckResult{State: "passed"}
	}}
	v, err := o.Observe(context.Background(), p)
	if err != nil || v.State != "unhealthy" || len(v.Checks) != 2 || calls != 1 {
		t.Fatal(v, err, calls)
	}
	s.Status = "exited"
	calls = 0
	v, err = o.Observe(context.Background(), p)
	if err != nil || calls != 0 || v.Checks[0].State != "skipped" {
		t.Fatal(v, err)
	}
	o.Read = func(context.Context, core.ServiceProfile) (PodmanSnapshot, error) {
		return PodmanSnapshot{}, errors.New("SSH password secret")
	}
	v, err = o.Observe(context.Background(), p)
	if err != nil || v.State != "unknown" || strings.Contains(v.Error, "secret") {
		t.Fatal(v, err)
	}
}
