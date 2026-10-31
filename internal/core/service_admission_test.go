package core

import (
	"path/filepath"
	"testing"
)

func TestServiceAdmissionDefaultsValidationAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := Open(path)
	s.RegisterNode("node", "192.0.2.10")
	for _, resource := range []ResourceRef{
		{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"},
		{Host: "node", Kind: "nfs-mount", Name: "/mnt/share"},
		{Host: "node", Kind: "nfs-export", Name: "/srv/share"},
		{Host: "node", Kind: "systemd-service", Name: "web.service", Owner: "root"},
	} {
		t.Run(resource.Kind, func(t *testing.T) {
			p := ServiceProfile{ID: resource.Kind, Name: "Generic", Resource: resource}
			v, err := s.SaveServiceProfile(p)
			if err != nil || v.Admission.MaxWaiting != 2 || v.Recovery.Enabled {
				t.Fatal(v, err)
			}
			for _, n := range []int{-1, 5, 100} {
				bad := p
				bad.Admission.MaxWaiting = n
				if _, err := s.SaveServiceProfile(bad); err == nil {
					t.Fatalf("accepted limit %d", n)
				}
			}
			v.Admission.MaxWaiting = 4
			updated, err := s.SaveServiceProfile(v)
			if err != nil || updated.Version == v.Version {
				t.Fatal("policy change did not revise profile", err)
			}
			legacy := p
			legacy.Version = "legacy-version"
			normal, err := NormalizedServiceProfile(legacy)
			if err != nil || normal.Admission.MaxWaiting != 2 || normal.Version != legacy.Version || legacy.Admission.MaxWaiting != 0 {
				t.Fatal("legacy normalization mutated authorization", normal, err)
			}
		})
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range reopened.ServiceProfiles() {
		if p.Admission.MaxWaiting != 4 {
			t.Fatal(p)
		}
	}
}

func TestServiceAdmissionAliasesShareMinimumAndOwnersRemainIndependent(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	p := ServiceProfile{ID: "first", Name: "First", Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "same", Mode: "rootless", Owner: "alice"}, Admission: ServiceAdmissionPolicy{MaxWaiting: 4}}
	first, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = "alias"
	p.Admission.MaxWaiting = 1
	alias, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = "bob"
	p.Resource.Owner = "bob"
	p.Admission.MaxWaiting = 3
	bob, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.ServiceResourceWaitingLimit(first.Resource.Key()) != 1 || s.ServiceResourceWaitingLimit(bob.Resource.Key()) != 3 {
		t.Fatal("alias bypass or owner collision")
	}
	if err := s.DeleteServiceProfile(alias.ID); err != nil {
		t.Fatal(err)
	}
	if s.ServiceResourceWaitingLimit(first.Resource.Key()) != 4 {
		t.Fatal("deleted policy retained phantom limit")
	}
}
