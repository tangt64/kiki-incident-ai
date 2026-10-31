package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestNFSProfilesValidateAndPersistWithoutEnablingRecovery(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	uid := 1001
	p := ServiceProfile{ID: "shared", Name: "Shared data", Resource: ResourceRef{Host: "node", Kind: "nfs-mount", Name: "/mnt/shared data"}, NFS: &NFSProfile{Server: "2001:db8::1", ExportPath: "/srv/share", ServerAliases: []string{"nfs.example.test"}, RequiredOptions: []string{"hard"}, Permissions: &NFSAccessPolicy{User: "appuser", UID: &uid, Read: true}}}
	first, err := s.SaveServiceProfile(p)
	if err != nil || first.ObservationEnabled || first.Recovery.Enabled || first.NFS.Transport != "tcp" || first.NFS.FstabPolicy != "required" || first.NFS.Port != 2049 {
		t.Fatal(first, err)
	}
	p.NFS.ServerAliases[0] = "mutated"
	p.NFS.RequiredOptions[0] = "soft"
	uid = 0
	copy, _ := s.ServiceProfile(p.ID)
	if copy.NFS.ServerAliases[0] != "nfs.example.test" || copy.NFS.RequiredOptions[0] != "hard" || *copy.NFS.Permissions.UID != 1001 {
		t.Fatal(copy)
	}
	copy.NFS.ServerAliases[0] = "another"
	*copy.NFS.Permissions.UID = 0
	again, _ := s.ServiceProfile(p.ID)
	if again.NFS.ServerAliases[0] != "nfs.example.test" || *again.NFS.Permissions.UID != 1001 {
		t.Fatal(again)
	}
	reopened, err := Open(s.path)
	if err != nil || reopened.ServiceProfiles()[0].NFS.ExportPath != "/srv/share" {
		t.Fatal(err)
	}
	for _, edit := range []func(*ServiceProfile){func(p *ServiceProfile) { p.Resource.Name = "relative" }, func(p *ServiceProfile) { p.Resource.Name = "/mnt/../share" }, func(p *ServiceProfile) { p.NFS.Server = "--delete" }, func(p *ServiceProfile) { p.NFS.Port = 65536 }, func(p *ServiceProfile) { p.NFS.Transport = "udp" }, func(p *ServiceProfile) { p.NFS.Version = "5" }, func(p *ServiceProfile) { p.NFS.RequiredOptions = []string{"rw", "ro"} }, func(p *ServiceProfile) { p.NFS.RequiredOptions = []string{"password=secret"} }, func(p *ServiceProfile) { p.NFS.Permissions.Mode = "777" }, func(p *ServiceProfile) {
		p.Resource.Kind = "podman-container"
		p.Resource.Name = "web"
		p.Resource.Mode = "rootless"
		p.Resource.Owner = "alice"
	}, func(p *ServiceProfile) {
		p.Mode = "autonomous"
		p.ObservationEnabled = true
		p.Recovery.Enabled = true
		p.Recovery.AllowedActions = []string{"restart"}
	}, func(p *ServiceProfile) { p.NFS = nil; p.ObservationEnabled = true }} {
		bad := cloneProfile(first)
		edit(&bad)
		if _, err = s.SaveServiceProfile(bad); err == nil {
			t.Fatal("invalid NFS policy accepted", bad)
		}
	}
}
func TestNFSExportClientsAndFindingCopies(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	p := ServiceProfile{ID: "export", Name: "Export", Resource: ResourceRef{Host: "node", Kind: "nfs-export", Name: "/srv/share"}, NFS: &NFSProfile{Clients: []NFSExportClient{{Client: "2001:db8::/64", RequiredOptions: []string{"rw", "root_squash"}}}}}
	p, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	copy, _ := s.ServiceProfile(p.ID)
	copy.NFS.Clients[0].RequiredOptions[0] = "ro"
	stored, _ := s.ServiceProfile(p.ID)
	if stored.NFS.Clients[0].RequiredOptions[0] != "rw" {
		t.Fatal(stored)
	}
	at := time.Now()
	v, err := s.SaveServiceObservation(ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: "unhealthy", ConfigurationState: "drift", Findings: []ServiceFinding{{Code: "configuration.exports", Area: "configuration", State: "failed", Detail: "mismatch"}}})
	if err != nil {
		t.Fatal(err)
	}
	v.Findings[0].Detail = "mutated"
	if s.ServiceObservations(p.ID, 1)[0].Findings[0].Detail != "mismatch" {
		t.Fatal("finding history was mutable")
	}
}
