package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

//go:embed podman_recover.py
var podmanRecoveryScript string

type podmanRecoveryProvider struct {
	observer   *serviceObserver
	automation *automationSettings
	enabled    bool
	remote     liveDemoRemote
}
type podmanRecoverySession struct {
	provider      *podmanRecoveryProvider
	view          core.ServiceRecoveryView
	credential    sshCredential
	policyVersion string
	release       func()
}

func credentialBinding(c sshCredential) string {
	c.Port = c.port()
	b, _ := json.Marshal(c)
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:])
}
func (p *podmanRecoveryProvider) Acquire(ctx context.Context, v core.ServiceRecoveryView) (service.RecoverySession, error) {
	if !p.enabled || p.automation == nil {
		return nil, errors.New("service recovery execution is disabled")
	}
	address, cred, err := p.observer.target(v.Profile)
	if err != nil {
		return nil, err
	}
	s := &podmanRecoverySession{provider: p, view: v, credential: cred, policyVersion: p.automation.get().PolicyVersion}
	if err = s.Check(ctx); err != nil {
		return nil, err
	}
	release, err := p.observer.store.AcquireNodeWork(ctx, v.Profile.Resource.Host, fmt.Sprintf("%s:%d", address, cred.port()), "service-recovery")
	if err != nil {
		return nil, err
	}
	s.release = release
	if err = s.Check(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *podmanRecoverySession) CredentialBinding() string { return credentialBinding(s.credential) }
func (s *podmanRecoverySession) Close() {
	if s.release != nil {
		s.release()
	}
}
func (s *podmanRecoverySession) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := s.provider
	if !p.enabled || p.automation == nil {
		return errors.New("service recovery is disabled")
	}
	policy := p.automation.get()
	if !policy.Enabled || policy.Paused || policy.Mode != "autonomous" || !policy.policyAuthorized() || policy.PolicyVersion != s.policyVersion {
		return errors.New("autonomous policy stopped or changed")
	}
	profile := s.view.Profile
	if err := policy.allows(core.Incident{Host: profile.Resource.Host, Unit: profile.Resource.Name}, time.Now().UTC()); err != nil {
		return errors.New("service recovery outside policy scope or execution window")
	}
	current := p.observer.store.ServiceRecoveryView(profile.ID)
	if name := current.Observation.ContainerName; name != "" && name != profile.Resource.Name {
		if err := policy.allows(core.Incident{Host: profile.Resource.Host, Unit: name}, time.Now().UTC()); err != nil {
			return errors.New("observed container is excluded by execution policy")
		}
	}
	if current.Profile.Version != profile.Version || current.Profile.Mode != "autonomous" || !current.Profile.Recovery.Enabled || current.Grant.ID != s.view.Grant.ID || !current.Grant.RevokedAt.IsZero() || !time.Now().Before(current.Grant.ExpiresAt) || !current.DependenciesReady {
		return errors.New("profile approval, dependency or revision changed")
	}
	address, cred, err := p.observer.target(current.Profile)
	if err != nil || address != s.view.Grant.Address || cred != s.credential || credentialBinding(cred) != s.view.Grant.CredentialBinding {
		return errors.New("execution target or user authorization changed")
	}
	return nil
}
func (s *podmanRecoverySession) Observe(ctx context.Context, purpose string) (service.Observation, error) {
	// Join the same bounded queue as explicit inspection/dry-run. Keep checking
	// authorization while waiting, without collection retries or attempt spending.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	v, err := s.provider.observer.inspectForAdmission(ctx, s.view.Profile.ID, purpose, true, s.Check)
	if err != nil {
		return v, err
	}
	return v, s.Check(ctx)
}

func (s *podmanRecoverySession) Execute(ctx context.Context, a core.ServiceRecoveryAttempt, before service.Observation) error {
	if err := s.Check(ctx); err != nil {
		return err
	}
	p := s.view.Profile
	if a.Resource != p.Resource || a.UID != s.view.Grant.UID || before.ContainerID != a.InstanceID || before.ProfileVersion != p.Version {
		return errors.New("execution plan identity mismatch")
	}
	deadline := time.Now().Add(15 * time.Second).Unix()
	if expiry := s.view.Grant.ExpiresAt.Unix(); expiry < deadline {
		deadline = expiry
	}
	command := podmanRecoveryPlan(p, a.InstanceID, a.UID, a.Action, before, deadline)
	if p.Resource.Mode == "rootful" && s.credential.User != "root" {
		command = "sudo -n -H -u root -- " + command
	}
	remote := s.provider.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	commandCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	output, err := remote(commandCtx, s.view.Grant.Address, s.credential, command)
	if err != nil || len(output) > 4096 {
		return errors.New("Podman execution failed or acknowledgement is unknown")
	}
	var answer struct {
		Succeeded   bool   `json:"command_succeeded"`
		ContainerID string `json:"container_id"`
		UID         int    `json:"uid"`
		Owner       string `json:"owner"`
		Action      string `json:"action"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(output, &answer) != nil || !answer.Succeeded || answer.Error != "" || answer.ContainerID != a.InstanceID || answer.UID != a.UID || answer.Owner != p.Resource.Owner || answer.Action != a.Action {
		return errors.New("Podman action did not acknowledge the approved execution identity")
	}
	return nil
}
func (s *podmanRecoverySession) Recovered(a core.ServiceRecoveryAttempt, before, after service.Observation) bool {
	if after.Error != "" || !after.RuntimeVerified || after.ContainerID != a.InstanceID || after.UID == nil || *after.UID != a.UID || after.Owner != a.Resource.Owner || after.RuntimeState != "running" || after.StartedAt.IsZero() || after.StartedAt.Before(a.At.Add(-5*time.Second)) || !after.StartedAt.After(before.StartedAt) || len(after.Checks) == 0 {
		return false
	}
	for _, check := range after.Checks {
		if check.State != "passed" {
			return false
		}
	}
	// A healthy result cached before this start/restart cannot verify its effect.
	if after.HealthStatus != "" && (after.HealthStatus != "healthy" || after.HealthCheckedAt.Before(after.StartedAt)) {
		return false
	}
	return after.Purpose == "verification" && !after.At.Before(a.At) && after.ProfileVersion == a.ProfileVersion && after.Resource == a.Resource && after.Address == a.Address
}

// Shared immutable plan builder. A dry-run may query sudo -l for this exact
// argument vector, but never invokes the plan.
func podmanRecoveryPlan(p core.ServiceProfile, instance string, uid int, action string, before core.ServiceObservation, deadline int64) string {
	request := map[string]any{"owner": p.Resource.Owner, "mode": p.Resource.Mode, "name": p.Resource.Name, "container_id": instance, "uid": uid, "action": action, "expected_runtime_state": before.RuntimeState, "expected_started_at": before.StartedAt.Format(time.RFC3339Nano), "expected_health_status": before.HealthStatus, "not_after": deadline}
	if before.StartedAt.IsZero() {
		request["expected_started_at"] = ""
	}
	data, _ := json.Marshal(request)
	script := "import base64\nscope={'__name__':'kiki_podman_recovery'}\nexec(base64.b64decode('" + base64.StdEncoding.EncodeToString([]byte(podmanReadScript)) + "'),scope)\nexec(base64.b64decode('" + base64.StdEncoding.EncodeToString([]byte(podmanRecoveryScript)) + "'),scope)\nscope['recovery_main']()\n"
	return "python3 -c " + quoteServiceArg(script) + " " + quoteServiceArg(base64.StdEncoding.EncodeToString(data))
}
