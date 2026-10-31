package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

func preflightAnswer(user string, uid int, elevate bool, sudo string) []byte {
	effectiveUser, effectiveUID := user, uid
	if elevate {
		effectiveUser, effectiveUID = "root", 0
	}
	b, _ := json.Marshal(map[string]any{"ssh_user": user, "ssh_uid": uid, "sudo_plan": sudo, "effective": map[string]any{"user": effectiveUser, "uid": effectiveUID, "podman": true, "mount": true, "mount_nfs": true, "mount_capability": true}})
	return b
}
func preflightState(r servicePreflight, code string) string {
	for _, c := range r.Checks {
		if c.Code == code {
			return c.State
		}
	}
	return "absent"
}

func TestDryRunDoesNotSaveOrExecute(t *testing.T) {
	for _, target := range []struct {
		owner, mode, user string
		uid               int
	}{{"alice", "rootless", "alice", 1001}, {"bob", "rootless", "bob", 1002}, {"root", "rootful", "root", 0}, {"root", "rootful", "operator", 1005}} {
		t.Run(target.user, func(t *testing.T) {
			f := newRecoveryFixture(t, target.owner, target.mode, target.user)
			read := f.o.remote
			f.o.remote = func(ctx context.Context, a string, c sshCredential, args ...string) ([]byte, error) {
				if strings.Contains(args[0], "Read-only identity/tools/capability") {
					return preflightAnswer(target.user, target.uid, target.user == "operator", "passed"), nil
				}
				return read(ctx, a, c, args...)
			}
			before := f.o.store.ServiceRecoveryView(f.p.ID)
			observations := f.o.store.ServiceObservations(f.p.ID, 100)
			for i := 0; i < 3; i++ {
				r, err := f.runtime.preflight(context.Background(), f.p)
				if err != nil || !r.Eligible || r.Outcome != "eligible" || r.Executed || !r.DryRun || r.Action != "start" {
					t.Fatalf("%+v %v", r, err)
				}
				encoded, _ := json.Marshal(r)
				if strings.Contains(string(encoded), "credential_binding") || strings.Contains(string(encoded), before.Grant.CredentialBinding) {
					t.Fatal("private binding exposed")
				}
			}
			if !reflect.DeepEqual(before, f.o.store.ServiceRecoveryView(f.p.ID)) || !reflect.DeepEqual(observations, f.o.store.ServiceObservations(f.p.ID, 100)) || f.executed.Load() != 0 || len(f.o.store.ServiceRecoveryAttempts(f.p.ID, 100)) != 0 {
				t.Fatal("dry-run changed recovery state")
			}
			// The original approved failure remains recoverable; dry-run consumed no budget.
			if _, err := f.runtime.engine.Recover(context.Background(), f.p.ID); err != nil || f.executed.Load() != 1 {
				t.Fatal(err)
			}
		})
	}
}

func TestDryRunReportsIndependentBlocksAndRedactsErrors(t *testing.T) {
	for _, scenario := range []string{"paused", "disabled", "revoked", "ssh", "sudo", "healthy", "changed-policy", "changed-profile"} {
		t.Run(scenario, func(t *testing.T) {
			f := newRecoveryFixture(t, "root", "rootful", "operator")
			if scenario == "paused" {
				p := f.runtime.provider.automation.get()
				p.Paused = true
				f.runtime.provider.automation.save(p)
			}
			if scenario == "disabled" {
				f.runtime.provider.enabled = false
			}
			if scenario == "revoked" {
				f.o.store.RevokeServiceRecovery(f.p.ID, "test")
			}
			read := f.o.remote
			f.o.remote = func(ctx context.Context, a string, c sshCredential, args ...string) ([]byte, error) {
				if strings.Contains(args[0], "Read-only identity/tools/capability") {
					if scenario == "ssh" {
						return nil, errors.New("SECRET SSH stderr")
					}
					if scenario == "changed-policy" {
						p := f.runtime.provider.automation.get()
						p.Paused = true
						f.runtime.provider.automation.save(p)
					}
					if scenario == "changed-profile" {
						p := f.p
						p.Name = "changed"
						f.o.store.SaveServiceProfile(p)
					}
					sudo := "passed"
					if scenario == "sudo" {
						sudo = "failed"
					}
					return preflightAnswer("operator", 1005, true, sudo), nil
				}
				if scenario == "healthy" {
					return json.Marshal(podmanTestSnapshot("root"))
				}
				return read(ctx, a, c, args...)
			}
			r, err := f.runtime.preflight(context.Background(), f.p)
			if strings.HasPrefix(scenario, "changed-") {
				if err == nil {
					t.Fatal("stale result accepted")
				}
				return
			}
			if err != nil || r.Eligible || r.Executed || f.executed.Load() != 0 {
				t.Fatalf("%+v %v", r, err)
			}
			if scenario == "healthy" && r.Outcome != "no_recovery_needed" {
				t.Fatal(r.Outcome)
			}
			codes := map[string]string{"paused": "execution_policy", "disabled": "execution_enabled", "revoked": "approval", "ssh": "ssh", "sudo": "sudo_authorization"}
			if code := codes[scenario]; code != "" && preflightState(r, code) != "failed" {
				t.Fatal(code, r.Checks)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "SECRET") {
				t.Fatal("private error exposed")
			}
		})
	}
}

func TestDryRunHTTPRoleRevisionAndStrictInput(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	for _, tc := range []struct {
		role, body string
		status     int
	}{{"viewer", `{}`, 403}, {"operator", `{}`, 400}, {"admin", `{"profile_version":"old"}`, 409}, {"admin", `{"profile_version":"v","execute":true}`, 400}} {
		req := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/recovery/dry-run", strings.NewReader(tc.body))
		req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: tc.role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
}

func TestNFSDryRunMissingMountAndPrivilegePolicy(t *testing.T) {
	for _, useSudo := range []bool{true, false} {
		t.Run(map[bool]string{true: "explicit-sudo", false: "no-sudo"}[useSudo], func(t *testing.T) {
			o, p, snapshot := nfsTestObserver(t, "nfs-mount")
			p.Mode = "autonomous"
			p.ObservationEnabled = true
			p.NFS.Version = "4.2"
			p.NFS.Permissions.Write = true
			p.NFS.Permissions.Execute = true
			p.NFS.MountRecovery = &core.NFSMountRecoveryPolicy{UseSudo: useSudo, Options: []string{"rw", "hard", "vers=4.2", "proto=tcp"}}
			p.Recovery = core.RecoveryPolicy{Enabled: true, AllowedActions: []string{"mount"}, FailureThreshold: 3, CooldownSeconds: 30, MaxAttempts: 1, VerifyTimeoutSeconds: 5, VerifyIntervalSeconds: 1}
			var err error
			p, err = o.store.SaveServiceProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			auto, _ := openAutomationSettings(filepath.Join(t.TempDir(), "policy.json"))
			auto.save(automationConfig{Enabled: true, Mode: "autonomous", Hosts: []string{"node"}, PolicyVersion: "p", PolicyApprovedBy: "admin", PolicyApprovedAt: time.Now()})
			runtime := newServiceRecovery(o, auto, true)
			o.remote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
				if strings.Contains(args[0], "Read-only identity/tools/capability") {
					return preflightAnswer("alice", 1001, useSudo, "passed"), nil
				}
				s := snapshot
				s.MountSafety = service.NFSMountSafety{State: "ready", ScopeID: "nfs-mount-scope-" + strings.Repeat("a", 64), TargetID: strings.Repeat("b", 64)}
				s.Mounts.Entries = nil
				s.Permissions = service.NFSPermissions{State: "not_requested"}
				return json.Marshal(s)
			}
			for i := 0; i < 3; i++ {
				if _, err = o.inspect(context.Background(), p.ID); err != nil {
					t.Fatal(err)
				}
			}
			v := o.store.ServiceRecoveryView(p.ID)
			_, err = o.store.GrantServiceRecovery(core.ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.RecoveryIdentity(), UID: *v.Observation.UID, ConnectionUser: "alice", CredentialBinding: credentialBinding(sshCredential{User: "alice"}), ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			before := o.store.ServiceRecoveryView(p.ID)
			r, err := runtime.preflight(context.Background(), p)
			if err != nil || r.Eligible != useSudo || r.Action != "mount" || r.Executed {
				t.Fatalf("%+v %v", r, err)
			}
			if !reflect.DeepEqual(before, o.store.ServiceRecoveryView(p.ID)) {
				t.Fatal("NFS dry-run consumed state")
			}
		})
	}
}
