package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

func TestNFSMountRecoveryProviderUsesExplicitSudoAndStableScope(t *testing.T) {
	for _, scenario := range []string{"verified", "root-ssh", "no-sudo", "disabled", "paused", "revoked", "command-failed", "verification-failed", "changed-scope", "changed-mount-id"} {
		t.Run(scenario, func(t *testing.T) {
			o, p, snapshot := nfsTestObserver(t, "nfs-mount")
			user := "alice"
			if scenario == "root-ssh" {
				user = "root"
				p.CredentialProfile = "root"
				p.NFS.Permissions.User = "root"
				snapshot.Actor = "root"
				snapshot.ActorUID = 0
				snapshot.Permissions.Actor = "root"
				snapshot.Permissions.ActorUID = 0
			}
			p.Mode = "autonomous"
			p.ObservationEnabled = true
			p.NFS.Version = "4.2"
			p.NFS.Permissions.Write = true
			p.NFS.Permissions.Execute = true
			p.NFS.MountRecovery = &core.NFSMountRecoveryPolicy{UseSudo: scenario != "no-sudo", Options: []string{"rw", "hard", "vers=4.2", "proto=tcp"}}
			p.Recovery = core.RecoveryPolicy{Enabled: true, AllowedActions: []string{"mount"}, FailureThreshold: 3, CooldownSeconds: 30, MaxAttempts: 1, VerifyTimeoutSeconds: 5, VerifyIntervalSeconds: 1}
			var err error
			p, err = o.store.SaveServiceProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "policy.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = auto.save(automationConfig{Enabled: true, Mode: "autonomous", Hosts: []string{"node"}, PolicyVersion: "p", PolicyApprovedBy: "admin", PolicyApprovedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			runtime := newServiceRecovery(o, auto, true)
			provider := runtime.engine.Providers["nfs-mount"].(*nfsMountRecoveryProvider)
			var executed atomic.Int32
			scope := "nfs-mount-scope-" + strings.Repeat("a", 64)
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				s := snapshot
				s.MountSafety = service.NFSMountSafety{State: "ready", ScopeID: scope, TargetID: strings.Repeat("b", 64)}
				s.Mounts.Entries = nil
				s.Permissions = service.NFSPermissions{State: "not_requested"}
				if executed.Load() > 0 {
					s.Permissions = snapshot.Permissions
					s.Mounts = snapshot.Mounts
					s.Mounts.Entries = append([]service.NFSEntry(nil), snapshot.Mounts.Entries...)
					s.MountSafety.State = "mounted"
					s.Mounts.Entries[0].MountID = "42"
					yes := true
					s.Permissions.Write = &yes
					s.Permissions.Execute = &yes
					if scenario == "verification-failed" {
						no := false
						s.Permissions.Write = &no
					}
					if scenario == "changed-scope" {
						s.MountSafety.ScopeID = "nfs-mount-scope-" + strings.Repeat("c", 64)
					}
					if scenario == "changed-mount-id" {
						s.Mounts.Entries[0].MountID = "99"
					}
				}
				return json.Marshal(s)
			}
			provider.remote = func(_ context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
				executed.Add(1)
				prefix := "sudo -n -H -u root -- python3 -c "
				if user == "root" {
					prefix = "python3 -c "
				}
				if address != "192.0.2.10" || c.User != user || len(args) != 1 || !strings.HasPrefix(args[0], prefix) || len(args[0]) > 30000 {
					t.Error("wrong target, privilege or command length")
				}
				req := decodeRecoveryCommand(t, args[0])
				if req["action"] != "mount" || req["scope_id"] != scope || req["target_id"] != strings.Repeat("b", 64) {
					t.Error(req)
				}
				if scenario == "command-failed" {
					return nil, errors.New("private SSH stderr")
				}
				return json.Marshal(map[string]any{"command_succeeded": true, "action": "mount", "uid": 0, "scope_id": scope, "target": p.Resource.Name, "mount_id": "42"})
			}
			for i := 0; i < 3; i++ {
				if _, err = o.inspect(context.Background(), p.ID); err != nil {
					t.Fatal(err)
				}
			}
			v := o.store.ServiceRecoveryView(p.ID)
			if !v.Observation.MountRecoveryReady || v.Budget.Failures != 3 {
				t.Fatal(v)
			}
			_, err = o.store.GrantServiceRecovery(core.ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: scope, UID: *v.Observation.UID, ConnectionUser: user, CredentialBinding: credentialBinding(sshCredential{User: user}), ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "disabled" {
				runtime.provider.enabled = false
			}
			if scenario == "paused" {
				config := auto.get()
				config.Paused = true
				auto.save(config)
			}
			if scenario == "revoked" {
				o.store.RevokeServiceRecovery(p.ID, "admin")
			}
			runtime.engine.MaxDuration = 900 * time.Millisecond
			runtime.engine.Wait = func(ctx context.Context, _ time.Duration) error { return serviceTestWait(ctx, 20*time.Millisecond) }
			a, err := runtime.engine.Recover(context.Background(), p.ID)
			if scenario == "verified" || scenario == "root-ssh" {
				if err != nil || a.State != "verified" || len(a.VerificationIDs) != 2 || executed.Load() != 1 {
					t.Fatal(a, err)
				}
			} else {
				if err == nil || a.State == "verified" {
					t.Fatal("unsafe result", a, err)
				}
			}
			if scenario == "no-sudo" || scenario == "disabled" || scenario == "paused" || scenario == "revoked" {
				if executed.Load() != 0 {
					t.Fatal("gate allowed execution")
				}
			}
			if len(o.store.NodeWorkStatus()) != 0 {
				t.Fatal("node gate leaked")
			}
		})
	}
}
func serviceTestWait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
