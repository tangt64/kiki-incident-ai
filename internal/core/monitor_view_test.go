package core

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMonitorCommitted(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "monitor.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := ServiceProfile{ID: "web", Version: "v1", Resource: ResourceRef{Host: "private-host"}, CredentialProfile: "private-key"}
	s.state.ServiceProfiles = []ServiceProfile{p}
	s.state.RegisteredNodes = []RegisteredNode{{Host: p.Resource.Host, Address: "private-address"}}
	o := ServiceObservation{ProfileID: p.ID, ID: "obs", ProfileVersion: p.Version, Address: "private-address", Resource: p.Resource, InstanceID: "x", ResourceKey: "r", State: "normal", RuntimeVerified: true, CompletedAt: time.Now().UTC()}
	s.state.ServiceObservations = []ServiceObservation{o}
	s.state.ServiceRecoveryAttempts = []ServiceRecoveryAttempt{{ProfileID: p.ID, ProfileVersion: p.Version, ResourceKey: "r", InstanceID: "x", Address: o.Address, ConnectionUser: "private-user", State: "verified", VerificationIDs: []string{"a", "b"}}}
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	get := func() string {
		b, ok := s.MonitorJSON(p.ID)
		if !ok {
			t.Error("missing view")
		}
		return b
	}
	want := get()
	if strings.Contains(want, "private") || !strings.Contains(want, "verified") || !strings.Contains(want, "normal") || !strings.Contains(want, "verification_ids") {
		t.Fatal(want)
	}
	s.mu.Lock()
	ch := make(chan string, 1)
	go func() { ch <- get() }()
	select {
	case v := <-ch:
		if v != want {
			t.Fatal("read drift")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked by writer")
	}
	s.mu.Unlock()
	s.state.ServiceObservations[0].State = "unhealthy"
	path := s.path
	s.path = filepath.Join(path, "cannot-save")
	if s.save() == nil || get() != want {
		t.Fatal("failed save visible")
	}
	s.path = path
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 500; n++ {
			get()
		}
	}()
	s.mu.Lock()
	for j := 0; j < 12; j++ {
		s.publishMonitorLocked()
	}
	s.mu.Unlock()
	wg.Wait()
	if !strings.Contains(get(), "unhealthy") {
		t.Fatal("not refreshed")
	}
	s.state.RegisteredNodes = nil
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), "observation\"") || strings.Contains(get(), "verified") {
		t.Fatal("detached node displayed")
	}
	s.state.ServiceProfiles = nil
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.MonitorJSON("web"); ok {
		t.Fatal("retained deleted profile")
	}
}
