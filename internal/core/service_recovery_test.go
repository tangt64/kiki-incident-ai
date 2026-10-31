package core

import (
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func recoveryStore(t *testing.T) (*Store, ServiceProfile) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("node", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	p, err := s.SaveServiceProfile(ServiceProfile{ID: "web", Name: "Web", ObservationEnabled: true, Resource: ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}, Mode: "autonomous", Checks: []ServiceCheck{{Kind: "http", From: "controller", Address: "http://127.0.0.1:8080/health"}}, Recovery: RecoveryPolicy{Enabled: true, AllowedActions: []string{"start", "restart"}, FailureThreshold: 3, CooldownSeconds: 30, MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}
func recoverySample(t *testing.T, s *Store, p ServiceProfile, state, purpose string, at time.Time) ServiceObservation {
	t.Helper()
	uid := 1001
	runtime := "running"
	functional := "passed"
	if state == "stopped" {
		runtime = "exited"
		functional = "skipped"
	}
	if state == "unhealthy" {
		functional = "failed"
	}
	if state == "unknown" {
		functional = "unknown"
	}
	v, err := s.SaveServiceObservation(ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: state, RuntimeState: runtime, FunctionalState: functional, RuntimeVerified: true, UID: &uid, Owner: "alice", ContainerID: strings.Repeat("a", 64), Purpose: purpose, Checks: []ServiceCheckResult{{Kind: "http", From: "controller", State: map[string]string{"passed": "passed", "failed": "failed", "skipped": "skipped", "unknown": "unknown"}[functional], At: at}}})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func recoveryGrant(t *testing.T, s *Store, p ServiceProfile) ServiceRecoveryGrant {
	t.Helper()
	v := s.ServiceRecoveryView(p.ID)
	g, err := s.GrantServiceRecovery(ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.InstanceIdentity(), UID: 1001, ConnectionUser: "alice", CredentialBinding: "credential-digest", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func failureSeries(t *testing.T, s *Store, p ServiceProfile) {
	t.Helper()
	at := time.Now().Add(-time.Second)
	if last := s.ServiceRecoveryView(p.ID).Observation.At; !last.Before(at) {
		at = last.Add(time.Microsecond)
	}
	for i := 0; i < 3; i++ {
		recoverySample(t, s, p, "stopped", "watch", at.Add(time.Duration(i)*time.Millisecond))
	}
}
func reserveRecovery(t *testing.T, s *Store, p ServiceProfile) ServiceRecoveryAttempt {
	t.Helper()
	v := s.ServiceRecoveryView(p.ID)
	a, err := s.ReserveServiceRecovery(p.ID, p.Version, v.Observation.ID, v.Grant.ID, "credential-digest")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRecoveryThresholdIgnoresPreflightAndBreaksOnUnknown(t *testing.T) {
	s, p := recoveryStore(t)
	at := time.Now().Add(-time.Second)
	recoverySample(t, s, p, "stopped", "watch", at)
	recoveryGrant(t, s, p)
	for i := 1; i < 5; i++ {
		recoverySample(t, s, p, "stopped", "preflight", at.Add(time.Duration(i)*time.Millisecond))
	}
	if s.ServiceRecoveryView(p.ID).Budget.Failures != 1 {
		t.Fatal("preflight manufactured failures")
	}
	recoverySample(t, s, p, "unknown", "watch", at.Add(10*time.Millisecond))
	if s.ServiceRecoveryView(p.ID).Budget.Failures != 0 {
		t.Fatal("unknown did not interrupt failure streak")
	}
	failureSeries(t, s, p)
	v := s.ServiceRecoveryView(p.ID)
	action, err := EvaluateServiceRecovery(v, time.Now())
	if err != nil || action != "start" {
		t.Fatal(action, err, v.Budget)
	}
	if _, err = EvaluateServiceRecovery(v, time.Now().Add(4*time.Minute)); err == nil {
		t.Fatal("stale failure authorized")
	}
}
func TestRecoveryReservationIsAtomicAndSurvivesRestart(t *testing.T) {
	s, p := recoveryStore(t)
	failureSeries(t, s, p)
	recoveryGrant(t, s, p)
	v := s.ServiceRecoveryView(p.ID)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ReserveServiceRecovery(p.ID, p.Version, v.Observation.ID, v.Grant.ID, "credential-digest"); err == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatal(accepted.Load())
	}
	reopened, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	view := reopened.ServiceRecoveryView(p.ID)
	history := reopened.ServiceRecoveryAttempts(p.ID, 10)
	if view.Budget.Attempts != 1 || view.Budget.InFlightID != "" || len(history) != 1 || history[0].State != "interrupted" {
		t.Fatal(view.Budget, history)
	}
	failureSeries(t, reopened, p)
	recoveryGrant(t, reopened, p)
	if _, err = EvaluateServiceRecovery(reopened.ServiceRecoveryView(p.ID), time.Now()); err == nil {
		t.Fatal("restart reset exhausted budget")
	}
	p.Name = "Revised profile"
	p, err = reopened.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	failureSeries(t, reopened, p)
	recoveryGrant(t, reopened, p)
	if reopened.ServiceRecoveryView(p.ID).Budget.Attempts != 1 {
		t.Fatal("profile edit reset attempt budget")
	}
}
func TestRecoveryExecutionRejectsRevocationAndCredentialChanges(t *testing.T) {
	for _, change := range []string{"revoked", "credential", "profile", "instance"} {
		t.Run(change, func(t *testing.T) {
			s, p := recoveryStore(t)
			failureSeries(t, s, p)
			recoveryGrant(t, s, p)
			a := reserveRecovery(t, s, p)
			binding := "credential-digest"
			switch change {
			case "revoked":
				if err := s.RevokeServiceRecovery(p.ID, "admin"); err != nil {
					t.Fatal(err)
				}
			case "credential":
				binding = "changed"
			case "profile":
				p.Name = "edited"
				if _, err := s.SaveServiceProfile(p); err != nil {
					t.Fatal(err)
				}
			case "instance":
				v := s.ServiceRecoveryView(p.ID).Observation
				v.At = time.Now()
				v.CompletedAt = v.At
				v.ContainerID = strings.Repeat("b", 64)
				if _, err := s.SaveServiceObservation(v); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.AuthorizeServiceRecoveryExecution(a.ID, binding); err == nil {
				t.Fatal("stale execution authorized")
			}
		})
	}
}
func TestRecoveryRequiresTwoFunctionalVerificationsAndStableBudgetReset(t *testing.T) {
	s, p := recoveryStore(t)
	failureSeries(t, s, p)
	recoveryGrant(t, s, p)
	a := reserveRecovery(t, s, p)
	if err := s.AuthorizeServiceRecoveryExecution(a.ID, "credential-digest"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkServiceRecoveryVerifying(a.ID); err != nil {
		t.Fatal(err)
	}
	first := recoverySample(t, s, p, "normal", "verification", time.Now())
	if _, err := s.FinishServiceRecovery(a.ID, "verified", "", []string{first.ID}); err == nil {
		t.Fatal("one verification accepted")
	}
	second := recoverySample(t, s, p, "normal", "verification", time.Now())
	done, err := s.FinishServiceRecovery(a.ID, "verified", "two verified checks", []string{first.ID, second.ID})
	if err != nil || done.State != "verified" {
		t.Fatal(done, err)
	}
	done.VerificationIDs[0] = "tampered"
	if s.ServiceRecoveryAttempts(p.ID, 1)[0].VerificationIDs[0] != first.ID {
		t.Fatal("history mutation")
	}
	b := s.ServiceRecoveryView(p.ID).Budget
	if b.Attempts != 1 {
		t.Fatal("verification reset attempt budget")
	}
	// Model a later stable sequence without waiting 30 wall-clock seconds.
	s2, p2 := recoveryStore(t)
	recoverySample(t, s2, p2, "stopped", "watch", time.Now().Add(-2*time.Minute))
	b = s2.ServiceRecoveryView(p2.ID).Budget
	b.Attempts = 1
	b.LastAttemptAt = time.Now().Add(-time.Minute)
	s2.state.ServiceRecoveryBudgets[p2.Resource.Key()] = b
	recoverySample(t, s2, p2, "normal", "watch", time.Now().Add(-40*time.Second))
	recoverySample(t, s2, p2, "normal", "watch", time.Now())
	if s2.ServiceRecoveryView(p2.ID).Budget.Attempts != 0 {
		t.Fatal("stable healthy period did not reopen budget")
	}
}
func TestRecoveryPolicySupportsProviderNeutralInstanceIdentity(t *testing.T) {
	// The common policy works with another adapter's canonical stopped state;
	// no Podman ID, executable or runtime mode is involved.
	now := time.Now()
	uid := 0
	p := ServiceProfile{ID: "unit", Version: "v1", Mode: "autonomous", ObservationEnabled: true, Resource: ResourceRef{Host: "node", Kind: "systemd-service", Name: "app.service", Owner: "root"}, ExpectedState: "running", Recovery: RecoveryPolicy{Enabled: true, AllowedActions: []string{"start"}, FailureThreshold: 2, MaxAttempts: 1, CooldownSeconds: 30}}
	o := ServiceObservation{ID: "o", ProfileVersion: p.Version, Resource: p.Resource, At: now, CompletedAt: now, State: "stopped", RuntimeState: "stopped", RuntimeVerified: true, UID: &uid, Address: "192.0.2.10", InstanceID: "unit-generation-17"}
	v := ServiceRecoveryView{Profile: p, Observation: o, DependenciesReady: true, Budget: ServiceRecoveryBudget{ProfileVersion: p.Version, InstanceID: o.InstanceID, Failures: 2, LastObservationAt: now}, Grant: ServiceRecoveryGrant{ID: "g", ProfileID: p.ID, ProfileVersion: p.Version, ResourceKey: p.Resource.Key(), Address: o.Address, InstanceID: o.InstanceID, UID: 0, ApprovedBy: "admin", ApprovedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}
	if action, err := EvaluateServiceRecovery(v, now); err != nil || action != "start" {
		t.Fatal(action, err)
	}
}

func TestRecoveryCooldownAndAttemptLimitApplyToEveryRetry(t *testing.T) {
	s, p := recoveryStore(t)
	p.Recovery.MaxAttempts = 2
	p, err := s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	failureSeries(t, s, p)
	recoveryGrant(t, s, p)
	a := reserveRecovery(t, s, p)
	if _, err = s.FinishServiceRecovery(a.ID, "failed", "unverified", nil); err != nil {
		t.Fatal(err)
	}
	failureSeries(t, s, p)
	if _, err = EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil || !strings.Contains(err.Error(), "cooldown") {
		t.Fatal(err)
	}
	b := s.ServiceRecoveryView(p.ID).Budget
	b.LastAttemptAt = time.Now().Add(-31 * time.Second)
	s.state.ServiceRecoveryBudgets[p.Resource.Key()] = b
	a = reserveRecovery(t, s, p)
	if a.Number != 2 {
		t.Fatal(a)
	}
	if _, err = s.FinishServiceRecovery(a.ID, "failed", "unverified", nil); err != nil {
		t.Fatal(err)
	}
	failureSeries(t, s, p)
	if _, err = EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal(err)
	}
}

func TestRecoveryApprovalDoesNotReviveAfterRecreateOrProfileRevert(t *testing.T) {
	for _, change := range []string{"recreate-profile", "revert-profile", "recreate-node"} {
		t.Run(change, func(t *testing.T) {
			s, p := recoveryStore(t)
			failureSeries(t, s, p)
			recoveryGrant(t, s, p)
			switch change {
			case "recreate-profile":
				if err := s.DeleteServiceProfile(p.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := s.SaveServiceProfile(p); err != nil {
					t.Fatal(err)
				}
			case "revert-profile":
				q := p
				q.Name = "changed"
				if _, err := s.SaveServiceProfile(q); err != nil {
					t.Fatal(err)
				}
				if _, err := s.SaveServiceProfile(p); err != nil {
					t.Fatal(err)
				}
			case "recreate-node":
				if err := s.RemoveNode("node"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.RegisterNode("node", "192.0.2.10"); err != nil {
					t.Fatal(err)
				}
			}
			failureSeries(t, s, p)
			v := s.ServiceRecoveryView(p.ID)
			if v.Grant.RevokedAt.IsZero() {
				t.Fatal("approval revived")
			}
			if _, err := EvaluateServiceRecovery(v, time.Now()); err == nil {
				t.Fatal("old approval reused")
			}
		})
	}
}
func TestRecoveryReservationSaveFailureCannotConsumeOrAuthorize(t *testing.T) {
	s, p := recoveryStore(t)
	failureSeries(t, s, p)
	recoveryGrant(t, s, p)
	v := s.ServiceRecoveryView(p.ID)
	s.path = t.TempDir()
	if _, err := s.ReserveServiceRecovery(p.ID, p.Version, v.Observation.ID, v.Grant.ID, "credential-digest"); err == nil {
		t.Fatal("failed audit persistence accepted")
	}
	if len(s.ServiceRecoveryAttempts(p.ID, 10)) != 0 || s.ServiceRecoveryView(p.ID).Budget.Attempts != 0 || s.ServiceRecoveryView(p.ID).Budget.InFlightID != "" {
		t.Fatal("failed reservation was not rolled back")
	}
}

func TestRecoveryEligibilityFailsClosedForIncompleteFacts(t *testing.T) {
	s, p := recoveryStore(t)
	failureSeries(t, s, p)
	recoveryGrant(t, s, p)
	for _, edit := range []func(*ServiceRecoveryView){func(v *ServiceRecoveryView) { v.DependenciesReady = false }, func(v *ServiceRecoveryView) { v.Grant.ExpiresAt = time.Now().Add(-time.Second) }, func(v *ServiceRecoveryView) { v.Observation.State = "missing" }, func(v *ServiceRecoveryView) { v.Observation.State = "unknown" }, func(v *ServiceRecoveryView) { v.Observation.RuntimeState = "paused" }, func(v *ServiceRecoveryView) { v.Observation.RuntimeVerified = false }, func(v *ServiceRecoveryView) { v.Observation.UID = nil }, func(v *ServiceRecoveryView) { v.Profile.Recovery.AllowedActions = []string{"restart"} }} {
		v := s.ServiceRecoveryView(p.ID)
		edit(&v)
		if _, err := EvaluateServiceRecovery(v, time.Now()); err == nil {
			t.Fatal("incomplete authorization accepted", v)
		}
	}
}
