package core

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceObservationPersistenceFreshnessAndCopies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.RegisterNode("node", "192.0.2.10")
	p, err := s.SaveServiceProfile(ServiceProfile{ID: "web", Name: "Generic service", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.ObservationEnabled {
		t.Fatal("legacy profile enabled remote checks")
	}
	uid := 1001
	at := time.Now().UTC()
	v := ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: "normal", FunctionalState: "passed", UID: &uid, Checks: []ServiceCheckResult{{Kind: "http", State: "passed"}}}
	if _, err = s.SaveServiceObservation(v); err != nil {
		t.Fatal(err)
	}
	uid = 0
	v.Checks[0].State = "failed"
	copy := s.ServiceObservations(p.ID, 1)[0]
	if *copy.UID != 1001 || copy.Checks[0].State != "passed" {
		t.Fatal(copy)
	}
	*copy.UID = 0
	copy.Checks[0].State = "failed"
	again := s.LatestServiceObservations("node")
	if len(again) != 1 || *again[0].UID != 1001 || again[0].Checks[0].State != "passed" {
		t.Fatal(again)
	}
	old := v
	old.At = at.Add(-time.Second)
	if _, err = s.SaveServiceObservation(old); !errors.Is(err, ErrStaleServiceObservation) {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil || len(reopened.ServiceObservations(p.ID, 10)) != 1 {
		t.Fatal(err)
	}
	p.Name = "Updated service"
	if _, err = s.SaveServiceProfile(p); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveServiceObservation(v); !errors.Is(err, ErrStaleServiceObservation) {
		t.Fatal(err)
	}
	if len(s.LatestServiceObservations("node")) != 0 || len(s.ServiceObservations(p.ID, 10)) != 1 {
		t.Fatal("obsolete revision leaked into latest results")
	}
}
func TestServiceObservationRejectsRemovedAndChangedNode(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	p, err := s.SaveServiceProfile(ServiceProfile{ID: "web", Name: "Web", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	v := ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: "normal"}
	if _, err = s.SaveServiceObservation(v); err != nil {
		t.Fatal(err)
	}
	s.RemoveNode("node")
	if _, err = s.SaveServiceObservation(v); !errors.Is(err, ErrStaleServiceObservation) {
		t.Fatal(err)
	}
	s.RegisterNode("node", "192.0.2.11")
	if _, err = s.SaveServiceObservation(v); !errors.Is(err, ErrStaleServiceObservation) {
		t.Fatal(err)
	}
	if len(s.LatestServiceObservations("")) != 0 {
		t.Fatal("old address returned as live")
	}
}
func TestPodmanProfileValidation(t *testing.T) {
	p := ServiceProfile{ID: "web", Name: "Web", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}}
	for _, edit := range []func(*ServiceProfile){
		func(p *ServiceProfile) { p.Resource.Name = "--all" }, func(p *ServiceProfile) { p.Resource.Name = "web;id" },
		func(p *ServiceProfile) { p.StartupGraceSeconds = -1 }, func(p *ServiceProfile) { p.HealthMaxAgeSeconds = 3601 },
		func(p *ServiceProfile) { p.Checks = []ServiceCheck{{Kind: "tcp", From: "node", Address: ":80"}} },
		func(p *ServiceProfile) {
			p.Checks = []ServiceCheck{{Kind: "tcp", From: "node", Address: "localhost:65536"}}
		},
		func(p *ServiceProfile) {
			p.Checks = []ServiceCheck{{Kind: "http", From: "node", Address: "http://user:password@localhost/"}}
		},
		func(p *ServiceProfile) { p.Checks = []ServiceCheck{{Kind: "runtime-health", From: "controller"}} },
		func(p *ServiceProfile) {
			p.Resource = ResourceRef{Host: "node", Kind: "nfs-mount", Name: "/mnt/share"}
			p.ObservationEnabled = true
		},
	} {
		bad := p
		edit(&bad)
		if _, err := NormalizedServiceProfile(bad); err == nil {
			t.Fatal("invalid profile accepted", bad)
		}
	}
	for _, address := range []string{"127.0.0.1:80", "[::1]:2049"} {
		v := p
		v.Checks = []ServiceCheck{{Kind: "tcp", From: "node", Address: address}}
		if _, err := NormalizedServiceProfile(v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestServiceCachedSummaryExpiresWithoutRewritingHistory(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	p, err := s.SaveServiceProfile(ServiceProfile{ID: "web", Name: "Web", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-4 * time.Minute)
	v := ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: "normal", FunctionalState: "passed"}
	if _, err = s.SaveServiceObservation(v); err != nil {
		t.Fatal(err)
	}
	latest := s.LatestServiceObservations("node")
	if len(latest) != 1 || !latest[0].Stale || latest[0].State != "unknown" || latest[0].FunctionalState != "unknown" {
		t.Fatal(latest)
	}
	history := s.ServiceObservations(p.ID, 1)
	if history[0].State != "normal" || history[0].Stale {
		t.Fatal(history)
	}
}
