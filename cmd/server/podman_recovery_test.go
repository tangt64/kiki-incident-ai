package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

type recoveryFixture struct {
	o         *serviceObserver
	p         core.ServiceProfile
	runtime   *serviceRecoveryRuntime
	executed  atomic.Int32
	reads     atomic.Int32
	startedAt time.Time
	action    string
}

func decodeRecoveryCommand(t *testing.T, command string) map[string]any {
	t.Helper()
	index := strings.LastIndex(command, " '")
	if index < 0 {
		t.Fatal("missing request")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(command[index+2:], "'"))
	if err != nil {
		t.Fatal(err)
	}
	var req map[string]any
	if err = json.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	return req
}
func newRecoveryFixture(t *testing.T, owner, mode, sshUser string) *recoveryFixture {
	t.Helper()
	o, p := newPodmanTestObserver(t)
	p.Mode = "autonomous"
	p.ObservationEnabled = true
	p.Resource.Owner = owner
	p.Resource.Mode = mode
	p.CredentialProfile = sshUser
	p.StartupGraceSeconds = 1
	p.Checks = []core.ServiceCheck{{Kind: "http", From: "controller", Address: "http://127.0.0.1:8080/health", TimeoutSeconds: 1}}
	p.Recovery = core.RecoveryPolicy{Enabled: true, AllowedActions: []string{"start", "restart"}, FailureThreshold: 3, MaxAttempts: 2, CooldownSeconds: 30, VerifyTimeoutSeconds: 10, VerifyIntervalSeconds: 1}
	p, err := o.store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = auto.save(automationConfig{Enabled: true, Mode: "autonomous", Hosts: []string{"node"}, PolicyVersion: "policy-1", PolicyApprovedBy: "admin", PolicyApprovedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f := &recoveryFixture{o: o, p: p, action: "start"}
	f.runtime = newServiceRecovery(o, auto, true)
	o.recovery = f.runtime
	f.runtime.engine.Wait = func(ctx context.Context, _ time.Duration) error {
		timer := time.NewTimer(200 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	f.runtime.engine.MaxDuration = 5 * time.Second
	o.probe = func(context.Context, core.ServiceCheck) core.ServiceCheckResult {
		return core.ServiceCheckResult{State: "passed"}
	}
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		f.reads.Add(1)
		v := podmanTestSnapshot(owner)
		v.Status = "exited"
		if f.executed.Load() > 0 {
			v.Status = "running"
			v.StartedAt = f.startedAt
		}
		return json.Marshal(v)
	}
	f.runtime.provider.remote = func(_ context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		if len(args) != 1 || address != "192.0.2.10" || c.User != sshUser {
			t.Error("wrong SSH target or execution account")
		}
		prefix := "python3 -c "
		if mode == "rootful" && sshUser != "root" {
			prefix = "sudo -n -H -u root -- python3 -c "
		}
		if !strings.HasPrefix(args[0], prefix) {
			t.Error("wrong execution privilege", args[0])
		}
		req := decodeRecoveryCommand(t, args[0])
		if req["owner"] != owner || req["mode"] != mode || req["container_id"] != strings.Repeat("a", 64) || req["action"] != f.action {
			t.Error(req)
		}
		f.startedAt = time.Now().UTC()
		f.executed.Add(1)
		uid := 1001
		if owner == "root" {
			uid = 0
		}
		if owner == "bob" {
			uid = 1002
		}
		return json.Marshal(map[string]any{"command_succeeded": true, "container_id": req["container_id"], "owner": owner, "uid": uid, "action": req["action"]})
	}
	for i := 0; i < 3; i++ {
		if _, err = o.inspect(context.Background(), p.ID); err != nil {
			t.Fatal(err)
		}
	}
	v := o.store.ServiceRecoveryView(p.ID)
	if _, err = o.store.GrantServiceRecovery(core.ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.ContainerID, UID: *v.Observation.UID, ConnectionUser: sshUser, CredentialBinding: credentialBinding(sshCredential{User: sshUser}), ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return f
}
func TestProfileRecoveryUsesOwnerAndVerifiesFunction(t *testing.T) {
	for _, target := range []struct{ owner, mode, user string }{{"alice", "rootless", "alice"}, {"bob", "rootless", "bob"}, {"root", "rootful", "root"}, {"root", "rootful", "operator"}} {
		t.Run(target.owner+target.user, func(t *testing.T) {
			f := newRecoveryFixture(t, target.owner, target.mode, target.user)
			a, err := f.runtime.engine.Recover(context.Background(), f.p.ID)
			if err != nil || a.State != "verified" || !a.CommandSucceeded || len(a.VerificationIDs) != 2 || f.executed.Load() != 1 {
				t.Fatal(a, err)
			}
			if f.o.store.ServiceRecoveryView(f.p.ID).Budget.Attempts != 1 {
				t.Fatal("verification bypassed retry accounting")
			}
			if len(f.o.store.List()) != 0 {
				t.Fatal("profile recovery altered legacy incidents")
			}
			if len(f.o.store.NodeWorkStatus()) != 0 {
				t.Fatal("execution gate leaked")
			}
		})
	}
}
func TestProfileRecoveryExecutionGatesBlockBeforeSSH(t *testing.T) {
	for _, change := range []string{"deployment-disabled", "paused", "observe-policy", "policy-disabled", "host-scope", "excluded", "grant-revoked", "wrong-ssh-user", "credentials-changed", "profile-edited"} {
		t.Run(change, func(t *testing.T) {
			f := newRecoveryFixture(t, "alice", "rootless", "alice")
			policy := f.runtime.provider.automation.get()
			switch change {
			case "deployment-disabled":
				f.runtime.provider.enabled = false
			case "paused":
				policy.Paused = true
			case "observe-policy":
				policy.Mode = "observe"
			case "policy-disabled":
				policy.Enabled = false
			case "host-scope":
				policy.Hosts = []string{"other"}
			case "excluded":
				policy.ExcludedServices = []string{"web"}
			case "grant-revoked":
				_ = f.o.store.RevokeServiceRecovery(f.p.ID, "admin")
			case "wrong-ssh-user":
				_ = f.o.credentials.saveProfile("alice", sshCredential{User: "bob"})
			case "credentials-changed":
				_ = f.o.credentials.saveProfile("alice", sshCredential{User: "alice", Port: 2222})
			case "profile-edited":
				f.p.Name = "edited"
				_, _ = f.o.store.SaveServiceProfile(f.p)
			}
			if err := f.runtime.provider.automation.save(policy); err != nil {
				t.Fatal(err)
			}
			reads := f.reads.Load()
			if _, err := f.runtime.engine.Recover(context.Background(), f.p.ID); err == nil {
				t.Fatal("blocked recovery authorized")
			}
			if f.executed.Load() != 0 || f.reads.Load() != reads {
				t.Fatal("held policy invoked SSH")
			}
		})
	}
}
func TestProfileRecoveryRechecksTargetAndFailureUnderNodeGate(t *testing.T) {
	for _, change := range []string{"replaced", "uid", "already-healthy", "unknown", "node-removed", "grant-revoked"} {
		t.Run(change, func(t *testing.T) {
			f := newRecoveryFixture(t, "alice", "rootless", "alice")
			f.o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				v := podmanTestSnapshot("alice")
				v.Status = "exited"
				switch change {
				case "replaced":
					v.ContainerID = strings.Repeat("b", 64)
				case "uid":
					v.UID++
				case "already-healthy":
					v.Status = "running"
				case "unknown":
					return nil, errors.New("secret-ssh-error")
				case "node-removed":
					_ = f.o.store.RemoveNode("node")
				case "grant-revoked":
					_ = f.o.store.RevokeServiceRecovery(f.p.ID, "admin")
				}
				return json.Marshal(v)
			}
			if _, err := f.runtime.engine.Recover(context.Background(), f.p.ID); err == nil {
				t.Fatal("stale preflight authorized")
			}
			if f.executed.Load() != 0 {
				t.Fatal("preflight drift executed mutation")
			}
		})
	}
}
func TestProfileRecoveryDoesNotTreatAcknowledgementAsRecovery(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	// Expire the verification interval after an actual failed probe. A tiny
	// wall-clock budget could expire in the preflight on a busy host.
	var checked atomic.Bool
	f.runtime.engine.Wait = func(context.Context, time.Duration) error {
		return context.DeadlineExceeded
	}
	// A command can acknowledge successfully while the application remains failed.
	f.o.probe = func(context.Context, core.ServiceCheck) core.ServiceCheckResult {
		if f.executed.Load() == 1 {
			checked.Store(true)
		}
		return core.ServiceCheckResult{State: "failed"}
	}
	a, err := f.runtime.engine.Recover(context.Background(), f.p.ID)
	if !errors.Is(err, context.DeadlineExceeded) || !checked.Load() || !a.CommandSucceeded || f.executed.Load() != 1 {
		t.Fatal(a, err)
	}
	if a.State != "failed" {
		t.Fatal(a)
	}
	if f.o.store.ServiceRecoveryView(f.p.ID).Budget.Attempts != 1 {
		t.Fatal("failed verification refunded attempt")
	}
}
func TestProfileRecoveryUnknownCommandOutcomeDoesNotRetryImmediately(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.runtime.provider.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		f.executed.Add(1)
		return []byte("secret-error"), errors.New("secret-error")
	}
	a, err := f.runtime.engine.Recover(context.Background(), f.p.ID)
	if err == nil || a.State != "failed" || f.executed.Load() != 1 {
		t.Fatal(a, err)
	}
	b, _ := json.Marshal(a)
	if strings.Contains(string(b), "secret-error") {
		t.Fatal(string(b))
	}
	if _, err = f.runtime.engine.Recover(context.Background(), f.p.ID); err == nil || f.executed.Load() != 1 {
		t.Fatal("ambiguous command replayed", err)
	}
}
func TestProfileRecoveryAPIApprovalPrivilegesAndCachedReads(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	send := func(method, path, role, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role, ID: "admin-1"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	base := "/api/service-profiles/" + f.p.ID
	reads := f.reads.Load()
	for _, path := range []string{"/api/service-recovery", base + "/recovery", base + "/recoveries"} {
		w := send("GET", path, "viewer", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "credential_binding") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, role := range []string{"viewer", "operator"} {
		for _, suffix := range []string{"/recovery/approve", "/recovery/revoke", "/recover"} {
			if w := send("POST", base+suffix, role, `{}`); w.Code != 403 {
				t.Fatal(w.Code)
			}
		}
	}
	if f.reads.Load() != reads || f.executed.Load() != 0 {
		t.Fatal("cached read or rejected request executed SSH")
	}
	if w := send("POST", base+"/recovery/approve", "admin", `{"ttl_seconds":3600}`); w.Code != 400 {
		t.Fatal("review identity omitted", w.Code)
	}
	if w := send("POST", base+"/recovery/approve", "admin", `{"ttl_seconds":3600,"profile_version":"old","observation_id":"old"}`); w.Code != 409 {
		t.Fatal("stale review accepted", w.Code)
	}
	view := f.o.store.ServiceRecoveryView(f.p.ID)
	approvalBody, _ := json.Marshal(map[string]any{"ttl_seconds": 3600, "profile_version": view.Profile.Version, "observation_id": view.Observation.ID})
	if w := send("POST", base+"/recovery/approve", "admin", string(approvalBody)); w.Code != 200 || strings.Contains(w.Body.String(), "credential_binding") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := send("POST", base+"/recovery/revoke", "admin", `{}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := send("POST", base+"/recover", "admin", `{}`); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestProfileRecoveryHonorsChangesWhileWaitingForSharedWriter(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	release, err := f.o.store.AcquireNodeWork(context.Background(), "node", "192.0.2.10:22", "other-writer")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { _, err := f.runtime.engine.Recover(context.Background(), f.p.ID); done <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status := f.o.store.NodeWorkStatus()
		waiting := false
		for _, s := range status {
			waiting = waiting || s.Waiting > 0
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recovery did not acquire shared writer gate")
		}
		time.Sleep(time.Millisecond)
	}
	policy := f.runtime.provider.automation.get()
	policy.Paused = true
	if err = f.runtime.provider.automation.save(policy); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("paused queued work executed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued recovery blocked")
	}
	if f.executed.Load() != 0 {
		t.Fatal("paused queued work executed")
	}
}

func TestProfileRecoveryRestartsUnhealthyRunningInstance(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.action = "restart"
	f.o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		v := podmanTestSnapshot("alice")
		if f.executed.Load() > 0 {
			v.StartedAt = f.startedAt
		}
		return json.Marshal(v)
	}
	f.o.probe = func(context.Context, core.ServiceCheck) core.ServiceCheckResult {
		state := "failed"
		if f.executed.Load() > 0 {
			state = "passed"
		}
		return core.ServiceCheckResult{State: state}
	}
	for i := 0; i < 3; i++ {
		if _, err := f.o.inspect(context.Background(), f.p.ID); err != nil {
			t.Fatal(err)
		}
	}
	a, err := f.runtime.engine.Recover(context.Background(), f.p.ID)
	if err != nil || a.Action != "restart" || a.State != "verified" || f.executed.Load() != 1 {
		t.Fatal(a, err)
	}
}
func TestProfileRecoveryPauseAfterCommandCannotPublishVerified(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	run := f.runtime.provider.remote
	f.runtime.provider.remote = func(ctx context.Context, a string, c sshCredential, args ...string) ([]byte, error) {
		out, err := run(ctx, a, c, args...)
		policy := f.runtime.provider.automation.get()
		policy.Paused = true
		if e := f.runtime.provider.automation.save(policy); e != nil {
			t.Error(e)
		}
		return out, err
	}
	a, err := f.runtime.engine.Recover(context.Background(), f.p.ID)
	if err == nil || a.State != "interrupted" || !a.CommandSucceeded || f.executed.Load() != 1 {
		t.Fatal(a, err)
	}
}
func TestProfileRecoveryRejectsHealthCachedBeforeRestart(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	view := f.o.store.ServiceRecoveryView(f.p.ID)
	session, err := f.runtime.provider.Acquire(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	before := view.Observation
	after := before
	now := time.Now()
	after.Purpose = "verification"
	after.At = now
	after.RuntimeState = "running"
	after.StartedAt = now
	after.Checks = []core.ServiceCheckResult{{State: "passed"}}
	after.HealthStatus = "healthy"
	after.HealthCheckedAt = now.Add(-time.Second)
	a := core.ServiceRecoveryAttempt{InstanceID: view.Grant.InstanceID, UID: view.Grant.UID, Resource: f.p.Resource, ProfileVersion: f.p.Version, Address: view.Grant.Address, At: now}
	if session.Recovered(a, before, after) {
		t.Fatal("pre-restart health accepted")
	}
	after.HealthCheckedAt = now
	if !session.Recovered(a, before, after) {
		t.Fatal("fresh health rejected")
	}
}

func TestProfileRecoveryIDProfileCannotBypassExcludedContainerName(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.p.Resource.Name = strings.Repeat("a", 64)
	p, err := f.o.store.SaveServiceProfile(f.p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err = f.o.inspect(context.Background(), p.ID); err != nil {
			t.Fatal(err)
		}
	}
	v := f.o.store.ServiceRecoveryView(p.ID)
	if _, err = f.o.store.GrantServiceRecovery(core.ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.ContainerID, UID: *v.Observation.UID, ConnectionUser: "alice", CredentialBinding: credentialBinding(sshCredential{User: "alice"}), ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	policy := f.runtime.provider.automation.get()
	policy.ExcludedServices = []string{"web"}
	if err = f.runtime.provider.automation.save(policy); err != nil {
		t.Fatal(err)
	}
	if _, err = f.runtime.engine.Recover(context.Background(), p.ID); err == nil {
		t.Fatal("container-name exclusion bypassed through ID profile")
	}
	if f.executed.Load() != 0 {
		t.Fatal("excluded container restarted")
	}
}
