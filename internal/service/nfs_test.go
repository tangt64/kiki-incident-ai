package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func nfsInt(v int) *int    { return &v }
func nfsBool(v bool) *bool { return &v }
func mountProfile() core.ServiceProfile {
	return core.ServiceProfile{ID: "shared-data", Name: "Shared data", Resource: core.ResourceRef{Host: "node", Kind: "nfs-mount", Name: "/mnt/shared data"}, NFS: &core.NFSProfile{Server: "nfs.example.test", ExportPath: "/srv/share", Version: "4.2", RequiredOptions: []string{"rw", "hard"}, ForbiddenOptions: []string{"soft"}, Permissions: &core.NFSAccessPolicy{User: "appuser", UID: nfsInt(1000), GID: nfsInt(2000), Mode: "0770", Read: true, Write: true, Execute: true}}}
}
func mountSnapshot() NFSSnapshot {
	p := mountProfile()
	entry := NFSEntry{Target: p.Resource.Name, MountID: "42", FSType: "nfs4", Server: p.NFS.Server, ExportPath: p.NFS.ExportPath, Options: []string{"rw", "hard", "vers=4.2", "proto=tcp"}}
	return NFSSnapshot{Path: p.Resource.Name, Kind: p.Resource.Kind, Actor: "appuser", ActorUID: 1000, Mounts: NFSTable{State: "ok", Entries: []NFSEntry{entry}}, Config: NFSTable{State: "ok", Entries: []NFSEntry{entry}}, Network: []NFSNetwork{{Code: "network.nfs_tcp", State: "passed"}}, Permissions: NFSPermissions{State: "ok", UID: 1000, GID: 2000, Mode: "0770", Directory: true, Actor: "appuser", ActorUID: 1000, Read: nfsBool(true), Write: nfsBool(true), Execute: nfsBool(true), ACL: "absent"}}
}
func TestNFSMountDiagnosisAndConfigurationStates(t *testing.T) {
	cases := []struct {
		name                           string
		edit                           func(*core.ServiceProfile, *NFSSnapshot)
		state, function, configuration string
	}{
		{"healthy", func(*core.ServiceProfile, *NFSSnapshot) {}, "normal", "passed", "valid"},
		{"missing mount", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Mounts.Entries = nil }, "missing", "failed", "valid"},
		{"unreadable namespace", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Mounts.State = "unknown" }, "unknown", "unknown", "valid"},
		{"shadowed mounts", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Mounts.Entries = append(s.Mounts.Entries, s.Mounts.Entries[0])
		}, "unknown", "unknown", "valid"},
		{"wrong server", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Mounts.Entries[0].Server = "other.example.test" }, "unhealthy", "failed", "valid"},
		{"wrong filesystem", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Mounts.Entries[0].FSType = "ext4" }, "unhealthy", "failed", "valid"},
		{"wrong protocol", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Mounts.Entries[0].Options = []string{"rw", "hard", "vers=3"}
		}, "unhealthy", "failed", "valid"},
		{"wrong transport", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Mounts.Entries[0].Options = []string{"rw", "hard", "vers=4.2", "proto=udp"}
		}, "unhealthy", "failed", "valid"},
		{"read only runtime", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Mounts.Entries[0].Options = []string{"ro", "hard", "vers=4.2"}
		}, "unhealthy", "failed", "valid"},
		{"forbidden soft", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Mounts.Entries[0].Options = []string{"rw", "soft", "vers=4.2"}
		}, "unhealthy", "failed", "valid"},
		{"fstab missing", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Config = NFSTable{State: "missing"} }, "unhealthy", "failed", "drift"},
		{"optional fstab", func(p *core.ServiceProfile, s *NFSSnapshot) {
			p.NFS.FstabPolicy = "optional"
			s.Config = NFSTable{State: "missing"}
		}, "normal", "passed", "valid"},
		{"forbidden persistence", func(p *core.ServiceProfile, s *NFSSnapshot) { p.NFS.FstabPolicy = "absent" }, "unhealthy", "failed", "drift"},
		{"fstab unknown", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Config.State = "unknown" }, "unknown", "unknown", "unknown"},
		{"invalid config", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Config.State = "invalid" }, "unhealthy", "failed", "invalid"},
		{"duplicate fstab", func(p *core.ServiceProfile, s *NFSSnapshot) {
			s.Config.Entries = append(s.Config.Entries, s.Config.Entries[0])
		}, "unhealthy", "failed", "invalid"},
		{"unclassified config", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Config.Entries[0].Unsupported = true }, "unknown", "unknown", "unknown"},
		{"conflicting config", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Config.Entries[0].Conflict = true }, "unhealthy", "failed", "invalid"},
		{"permissions not requested", func(p *core.ServiceProfile, s *NFSSnapshot) { p.NFS.Permissions = nil }, "unknown", "unknown", "valid"},
		{"wrong numeric uid", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Permissions.UID = 65534 }, "unhealthy", "failed", "valid"},
		{"access denied", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Permissions.Write = nfsBool(false) }, "unhealthy", "failed", "valid"},
		{"different app user", func(p *core.ServiceProfile, s *NFSSnapshot) { p.NFS.Permissions.User = "other" }, "unknown", "unknown", "valid"},
		{"stale handle", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Permissions.State = "stale" }, "unhealthy", "failed", "valid"},
		{"busy blocked probe", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Permissions.State = "busy" }, "unknown", "unknown", "valid"},
		{"timeout probe", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Permissions.State = "timeout" }, "unknown", "unknown", "valid"},
		{"network failed", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Network[0].State = "failed" }, "unhealthy", "failed", "valid"},
		{"network unknown", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Network = nil }, "unknown", "unknown", "valid"},
		{"changed during probe", func(p *core.ServiceProfile, s *NFSSnapshot) { s.Changed = true }, "unknown", "unknown", "unknown"},
		{"expected unmounted", func(p *core.ServiceProfile, s *NFSSnapshot) {
			p.ExpectedState = "unmounted"
			s.Mounts.Entries = nil
			s.Network = nil
			s.Permissions = NFSPermissions{}
		}, "normal", "skipped", "valid"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			p, s := mountProfile(), mountSnapshot()
			test.edit(&p, &s)
			o := NFSObserver{Read: func(context.Context, core.ServiceProfile) (NFSSnapshot, error) { return s, nil }}
			v, err := o.Observe(context.Background(), p)
			if err != nil || v.State != test.state || v.FunctionalState != test.function || v.ConfigurationState != test.configuration {
				t.Fatal(v, err)
			}
			for _, f := range v.Evidence {
				if f.Source != "service-observation" {
					t.Fatal(f)
				}
			}
		})
	}
}
func exportProfile() core.ServiceProfile {
	return core.ServiceProfile{ID: "server-share", Name: "Server share", Resource: core.ResourceRef{Host: "node", Kind: "nfs-export", Name: "/srv/share"}, NFS: &core.NFSProfile{Version: "4.2", Clients: []core.NFSExportClient{{Client: "192.0.2.0/24", RequiredOptions: []string{"rw", "sync", "root_squash"}}}, Permissions: &core.NFSAccessPolicy{User: "root", UID: nfsInt(0), GID: nfsInt(0), Mode: "0755"}}}
}
func exportSnapshot() NFSSnapshot {
	p := exportProfile()
	entry := NFSEntry{Target: p.Resource.Name, Client: p.NFS.Clients[0].Client, Options: []string{"rw", "sync"}}
	return NFSSnapshot{Path: p.Resource.Name, Kind: p.Resource.Kind, Actor: "root", ActorUID: 0, Config: NFSTable{State: "ok", Entries: []NFSEntry{entry}}, ActiveExports: NFSTable{State: "ok", Entries: []NFSEntry{entry}}, NFSD: "active", Versions: []string{"3", "4", "4.1", "4.2"}, Network: []NFSNetwork{{Code: "network.nfs_tcp", State: "passed"}}, Permissions: NFSPermissions{State: "ok", UID: 0, GID: 0, Mode: "0755", Directory: true, Actor: "root", ActorUID: 0}}
}
func TestNFSExportPolicyAndRuntimeDrift(t *testing.T) {
	cases := []struct {
		name          string
		edit          func(*NFSSnapshot)
		state, config string
	}{
		{"healthy defaults", func(*NFSSnapshot) {}, "normal", "valid"},
		{"active exports unavailable", func(s *NFSSnapshot) { s.ActiveExports.State = "unknown" }, "unknown", "valid"},
		{"inactive nfsd", func(s *NFSSnapshot) { s.NFSD = "inactive" }, "unhealthy", "valid"},
		{"unknown nfsd", func(s *NFSSnapshot) { s.NFSD = "unknown" }, "unknown", "valid"},
		{"unsupported server version", func(s *NFSSnapshot) { s.Versions = []string{"3"} }, "unhealthy", "valid"},
		{"unknown versions", func(s *NFSSnapshot) { s.Versions = nil }, "unknown", "valid"},
		{"wildcard config", func(s *NFSSnapshot) {
			s.Config.Entries = append(s.Config.Entries, NFSEntry{Target: s.Path, Client: "*", Options: []string{"rw"}})
		}, "unhealthy", "drift"},
		{"duplicate client", func(s *NFSSnapshot) { s.Config.Entries = append(s.Config.Entries, s.Config.Entries[0]) }, "unhealthy", "invalid"},
		{"no root squash", func(s *NFSSnapshot) { s.Config.Entries[0].Options = []string{"rw", "sync", "no_root_squash"} }, "unhealthy", "drift"},
		{"unapplied exports", func(s *NFSSnapshot) { s.ActiveExports.Entries[0].Options = []string{"ro", "sync"} }, "unhealthy", "drift"},
		{"scoped security flavor", func(s *NFSSnapshot) { s.Config.Entries[0].Unsupported = true }, "unknown", "unknown"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			p, s := exportProfile(), exportSnapshot()
			test.edit(&s)
			v, err := (NFSObserver{Read: func(context.Context, core.ServiceProfile) (NFSSnapshot, error) { return s, nil }}).Observe(context.Background(), p)
			if err != nil || v.State != test.state || v.ConfigurationState != test.config {
				t.Fatal(v, err)
			}
		})
	}
}
func TestNFSConfigurationContractViewpointsAliasesAndFailurePrivacy(t *testing.T) {
	p, s := mountProfile(), mountSnapshot()
	p.NFS.Server = "2001:db8::1"
	p.NFS.ServerAliases = []string{"nfs.example.test"}
	p.Checks = []core.ServiceCheck{{Kind: "tcp", From: "controller", Address: "127.0.0.1:2049"}, {Kind: "tcp", From: "node", Address: "127.0.0.1:2049"}}
	s.NodeChecks = []IndexedCheck{{Index: 1, Result: core.ServiceCheckResult{State: "passed"}}}
	calls := 0
	o := NFSObserver{Read: func(context.Context, core.ServiceProfile) (NFSSnapshot, error) { return s, nil }, Probe: func(_ context.Context, c core.ServiceCheck) core.ServiceCheckResult {
		calls++
		if c.From != "controller" {
			t.Fatal(c)
		}
		return core.ServiceCheckResult{State: "passed"}
	}}
	v, err := o.Observe(context.Background(), p)
	if err != nil || v.State != "normal" || calls != 1 || len(v.Checks) != 2 {
		t.Fatal(v, err, calls)
	}
	config, err := o.ValidateConfiguration(context.Background(), p)
	if err != nil || config.State != "valid" {
		t.Fatal(config, err)
	}
	for _, f := range config.Findings {
		if f.Area != "configuration" {
			t.Fatal(f)
		}
	}
	o.Read = func(context.Context, core.ServiceProfile) (NFSSnapshot, error) {
		return NFSSnapshot{}, errors.New("secret-credential")
	}
	v, err = o.Observe(context.Background(), p)
	b, _ := json.Marshal(v)
	if err != nil || v.State != "unknown" || strings.Contains(string(b), "secret-credential") {
		t.Fatal(string(b), err)
	}
}
func TestNFSCancellationCannotPublishNormal(t *testing.T) {
	p, s := mountProfile(), mountSnapshot()
	ctx, cancel := context.WithCancel(context.Background())
	o := NFSObserver{Now: func() time.Time { return time.Now() }, Read: func(context.Context, core.ServiceProfile) (NFSSnapshot, error) { cancel(); return s, nil }}
	v, err := o.Observe(ctx, p)
	if err != nil || v.State != "unknown" || v.ConfigurationState != "unknown" {
		t.Fatal(v, err)
	}
}
