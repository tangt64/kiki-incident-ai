package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServiceProfilesMigrateWithoutEnablingRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"events":[],"incidents":[],"registered_nodes":[{"host":"node","address":"192.0.2.10"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.ServiceProfiles()) != 0 || len(s.AnalysisJobs(10)) != 0 {
		t.Fatal("legacy state gained active features")
	}
	p := ServiceProfile{ID: "web", Name: "Generic web", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "appuser"}}
	v, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	if v.Mode != "observe" || len(v.Recovery.AllowedActions) != 0 || v.Version == "" {
		t.Fatal(v)
	}
	reopened, err := Open(path)
	if err != nil || len(reopened.ServiceProfiles()) != 1 {
		t.Fatal(err)
	}
	for _, change := range []func(*ServiceProfile){func(p *ServiceProfile) { p.Mode = "autonomous" }, func(p *ServiceProfile) { p.Recovery.AllowedActions = []string{"restart"} }} {
		bad := p
		change(&bad)
		if _, err = s.SaveServiceProfile(bad); err == nil {
			t.Fatal("new profile expanded execution authorization")
		}
	}
}
func TestProfilesUseOwnerIdentityValidateDependenciesAndCopyInputs(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	a := ResourceRef{Host: "node", Kind: "podman-container", Name: "same-name", Mode: "rootless", Owner: "alice"}
	b := a
	b.Owner = "bob"
	if a.Key() == b.Key() {
		t.Fatal("owners share identity")
	}
	a.Owner = "root"
	if a.Validate() == nil {
		t.Fatal("root accepted as rootless owner")
	}
	base := ServiceProfile{ID: "storage", Name: "Shared storage", Resource: ResourceRef{Host: "node", Kind: "nfs-mount", Name: "/mnt/storage"}}
	if _, err := s.SaveServiceProfile(base); err != nil {
		t.Fatal(err)
	}
	web := ServiceProfile{ID: "web", Name: "Web", Resource: b, Dependencies: []string{"storage"}, Checks: []ServiceCheck{{Kind: "http", From: "node", Address: "http://127.0.0.1:8080/health"}}}
	first, err := s.SaveServiceProfile(web)
	if err != nil {
		t.Fatal(err)
	}
	web.Checks[0].Address = "http://unexpected/"
	if s.ServiceProfiles()[1].Checks[0].Address != first.Checks[0].Address {
		t.Fatal("input mutation changed stored profile")
	}
	base.Dependencies = []string{"web"}
	if _, err = s.SaveServiceProfile(base); err == nil {
		t.Fatal("dependency cycle accepted")
	}
	if s.DeleteServiceProfile("storage") == nil {
		t.Fatal("referenced dependency deleted")
	}
	web.Dependencies = []string{"missing"}
	if _, err = s.SaveServiceProfile(web); err == nil {
		t.Fatal("missing dependency accepted")
	}
}

func TestProfileExpectedStateAndManagerMatchResource(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.RegisterNode("node", "192.0.2.10")
	export := ServiceProfile{ID: "export", Name: "NFS export", Resource: ResourceRef{Host: "node", Kind: "nfs-export", Name: "/srv/share"}}
	v, err := s.SaveServiceProfile(export)
	if err != nil || v.ExpectedState != "present" {
		t.Fatal(v, err)
	}
	for _, edit := range []func(*ServiceProfile){func(p *ServiceProfile) { p.ExpectedState = "running" }, func(p *ServiceProfile) { p.Manager = "systemd-user" }, func(p *ServiceProfile) { p.Checks = []ServiceCheck{{Kind: "runtime-health", From: "node"}} }} {
		p := export
		edit(&p)
		if _, err = s.SaveServiceProfile(p); err == nil {
			t.Fatal("incompatible resource policy accepted", p)
		}
	}
}
