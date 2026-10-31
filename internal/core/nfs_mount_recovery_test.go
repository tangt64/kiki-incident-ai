package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nfsAutoProfile() ServiceProfile {
	return ServiceProfile{ID: "share", Name: "Shared mount", Resource: ResourceRef{Host: "node", Kind: "nfs-mount", Name: "/mnt/share"}, Mode: "autonomous", ObservationEnabled: true, Manager: "direct", ExpectedState: "mounted",
		NFS:      &NFSProfile{Server: "192.0.2.20", ExportPath: "/", Version: "4.2", Permissions: &NFSAccessPolicy{User: "app", Read: true, Write: true, Execute: true}, MountRecovery: &NFSMountRecoveryPolicy{UseSudo: true, Options: []string{"rw", "hard", "vers=4.2", "proto=tcp"}}},
		Recovery: RecoveryPolicy{Enabled: true, AllowedActions: []string{"mount"}, FailureThreshold: 3, CooldownSeconds: 30, MaxAttempts: 2}}
}
func TestNFSMountRecoveryProfileIsExplicitAndLimited(t *testing.T) {
	p, err := NormalizedServiceProfile(nfsAutoProfile())
	if err != nil {
		t.Fatal(err)
	}
	v3 := nfsAutoProfile()
	v3.NFS.Version = "3"
	v3.NFS.MountRecovery.Options = []string{"rw", "hard", "vers=3", "proto=tcp"}
	if _, err := NormalizedServiceProfile(v3); err == nil {
		t.Fatal("implicit v3 locking accepted")
	}
	v3.NFS.MountRecovery.Options = append(v3.NFS.MountRecovery.Options, "nolock")
	if _, err := NormalizedServiceProfile(v3); err != nil {
		t.Fatal(err)
	}
	copy := cloneProfile(p)
	copy.NFS.MountRecovery.Options[0] = "ro"
	if p.NFS.MountRecovery.Options[0] != "rw" {
		t.Fatal("mount options alias stored profile")
	}
	for _, edit := range []func(*ServiceProfile){
		func(p *ServiceProfile) { p.NFS.MountRecovery = nil }, func(p *ServiceProfile) { p.Recovery.AllowedActions = []string{"restart"} },
		func(p *ServiceProfile) { p.ExpectedState = "unmounted" }, func(p *ServiceProfile) { p.NFS.FstabPolicy = "optional" },
		func(p *ServiceProfile) { p.NFS.Version = "4" }, func(p *ServiceProfile) { p.NFS.Permissions.Write = false },
		func(p *ServiceProfile) { p.Resource.Name = "/etc/mount" }, func(p *ServiceProfile) { p.Resource.Name = "/" },
		func(p *ServiceProfile) { p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "bg") },
		func(p *ServiceProfile) {
			p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "helper=evil")
		},
		func(p *ServiceProfile) { p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "remount") },
		func(p *ServiceProfile) {
			p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "port=9999")
		},
		func(p *ServiceProfile) { p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "rw") },
		func(p *ServiceProfile) { p.NFS.MountRecovery.Options = append(p.NFS.MountRecovery.Options, "ro") },
		func(p *ServiceProfile) { p.NFS.MountRecovery.Options[1] = "soft" },
	} {
		bad := cloneProfile(p)
		edit(&bad)
		if _, err := NormalizedServiceProfile(bad); err == nil {
			t.Fatalf("unsafe plan accepted: %+v", bad)
		}
	}
}
func nfsRecoverySample(t *testing.T, s *Store, p ServiceProfile, state, purpose string, at time.Time) ServiceObservation {
	t.Helper()
	uid := 10001
	v := ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: state, RuntimeState: "unmounted", ExpectedState: "mounted", ConfigurationState: "valid", FunctionalState: "unknown", RuntimeVerified: true, UID: &uid, Owner: "app", RecoveryScopeID: "nfs-mount-scope-" + strings.Repeat("a", 64), NFSMountTargetID: strings.Repeat("b", 64), MountRecoveryReady: true, Purpose: purpose}
	if state == "normal" {
		v.RuntimeState = "mounted"
		v.FunctionalState = "passed"
		v.InstanceID = "nfs-mount-42"
		v.MountRecoveryReady = false
	}
	v, err := s.SaveServiceObservation(v)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func TestNFSMountRecoveryIdentitySurvivesMountAndVerification(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	s.RegisterNode("node", "192.0.2.10")
	p, err := s.SaveServiceProfile(nfsAutoProfile())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Second)
	nfsRecoverySample(t, s, p, "normal", "watch", base)
	v := s.ServiceRecoveryView(p.ID)
	g, err := s.GrantServiceRecovery(ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.RecoveryIdentity(), UID: 10001, ConnectionUser: "app", CredentialBinding: "binding", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		nfsRecoverySample(t, s, p, "missing", "watch", base.Add(time.Duration(i)*time.Millisecond))
	}
	v = s.ServiceRecoveryView(p.ID)
	if action, err := EvaluateServiceRecovery(v, time.Now()); err != nil || action != "mount" {
		t.Fatal(action, err)
	}
	a, err := s.ReserveServiceRecovery(p.ID, p.Version, v.Observation.ID, g.ID, "binding")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AuthorizeServiceRecoveryExecution(a.ID, "binding"); err != nil {
		t.Fatal(err)
	}
	s.MarkServiceRecoveryVerifying(a.ID)
	one := nfsRecoverySample(t, s, p, "normal", "verification", time.Now())
	two := nfsRecoverySample(t, s, p, "normal", "verification", time.Now().Add(time.Microsecond))
	if one.InstanceIdentity() == a.InstanceID || one.RecoveryIdentity() != a.InstanceID {
		t.Fatal("runtime mount ID and stable approval scope were conflated")
	}
	if _, err = s.FinishServiceRecovery(a.ID, "verified", "checked", []string{one.ID, two.ID}); err != nil {
		t.Fatal(err)
	}
	if b := s.ServiceRecoveryView(p.ID).Budget; b.Attempts != 1 || b.HealthyCount != 0 {
		t.Fatal("verification reopened retry budget", b)
	}
	for i := 0; i < 3; i++ {
		nfsRecoverySample(t, s, p, "missing", "watch", time.Now())
	}
	if _, err = EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil || !strings.Contains(err.Error(), "cooldown") {
		t.Fatal(err)
	}
}
func TestNFSOnlySafeMissingMountHasAnAction(t *testing.T) {
	uid := 10001
	v := ServiceObservation{Resource: ResourceRef{Kind: "nfs-mount"}, State: "missing", RuntimeState: "unmounted", ExpectedState: "mounted", RuntimeVerified: true, UID: &uid, ConfigurationState: "valid", RecoveryScopeID: "scope", NFSMountTargetID: "target", MountRecoveryReady: true}
	if RecoveryFailureAction(v) != "mount" {
		t.Fatal("safe missing mount rejected")
	}
	for _, edit := range []func(*ServiceObservation){func(v *ServiceObservation) { v.State = "unknown" }, func(v *ServiceObservation) { v.RuntimeState = "wrong_source" }, func(v *ServiceObservation) { v.ConfigurationState = "drift" }, func(v *ServiceObservation) { v.MountRecoveryReady = false }, func(v *ServiceObservation) { v.RecoveryScopeID = "" }, func(v *ServiceObservation) { v.Error = "unavailable" }, func(v *ServiceObservation) { v.Resource.Kind = "nfs-export" }} {
		bad := v
		edit(&bad)
		if RecoveryFailureAction(bad) != "" {
			t.Fatal("unsafe observation authorized mount", bad)
		}
	}
}
