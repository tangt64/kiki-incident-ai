package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"time"

	"kiki-incident-ai/internal/core"
)

//go:embed service_preflight.py
var servicePreflightScript string

type servicePreflightCheck struct {
	Code   string `json:"code"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}
type servicePreflight struct {
	PlanID         string                  `json:"plan_id,omitempty"`
	ProfileID      string                  `json:"profile_id"`
	ProfileVersion string                  `json:"profile_version"`
	CheckedAt      time.Time               `json:"checked_at"`
	CompletedAt    time.Time               `json:"completed_at"`
	DryRun         bool                    `json:"dry_run"`
	Executed       bool                    `json:"executed"`
	Eligible       bool                    `json:"eligible"`
	Outcome        string                  `json:"outcome"`
	Action         string                  `json:"action,omitempty"`
	Address        string                  `json:"address,omitempty"`
	SSHUser        string                  `json:"ssh_user,omitempty"`
	GrantID        string                  `json:"grant_id,omitempty"`
	ObservationID  string                  `json:"observation_id,omitempty"`
	Checks         []servicePreflightCheck `json:"checks"`
	Observation    core.ServiceObservation `json:"observation"`
	Limits         []string                `json:"limits"`
}

func (r *servicePreflight) add(code string, passed bool, detail string) {
	state := "failed"
	if passed {
		state = "passed"
	}
	r.Checks = append(r.Checks, servicePreflightCheck{code, state, detail})
}

// Explicit POST only: never run SSH as a consequence of rendering or polling.
func registerServicePreflight(mux *http.ServeMux, runtime *serviceRecoveryRuntime) {
	mux.HandleFunc("POST /api/service-profiles/{id}/recovery/dry-run", func(w http.ResponseWriter, r *http.Request) {
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		if actor.Role != "admin" && actor.Role != "operator" {
			http.Error(w, "administrator or operator required", 403)
			return
		}
		var input struct {
			PlanID         string `json:"plan_id,omitempty"`
			ProfileVersion string `json:"profile_version"`
		}
		if !decode(w, r, &input) {
			return
		}
		p, ok := runtime.observer.store.ServiceProfile(r.PathValue("id"))
		if !ok {
			http.Error(w, "profile not found", 404)
			return
		}
		if input.ProfileVersion == "" {
			http.Error(w, "reviewed profile_version required", 400)
			return
		}
		if p.Version != input.ProfileVersion {
			http.Error(w, "reviewed profile changed", 409)
			return
		}
		if p.Goal != nil {
			v := runtime.observer.store.ServiceRecoveryView(p.ID)
			if input.PlanID == "" || input.PlanID != v.Grant.PlanID {
				http.Error(w, "reviewed approved plan_id required", 409)
				return
			}
		}
		result, err := runtime.preflight(r.Context(), p)
		if err != nil {
			serviceObservationHTTPError(w, err)
			return
		}
		respond(w, 200, result)
	})
}

func (runtime *serviceRecoveryRuntime) preflight(ctx context.Context, p core.ServiceProfile) (servicePreflight, error) {
	select {
	case runtime.preflightSlots <- struct{}{}:
	default:
		return servicePreflight{}, errServicePreflightCapacity
	}
	defer func() { <-runtime.preflightSlots }()
	s, provider := runtime.observer, runtime.provider
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	initial := s.store.ServiceRecoveryView(p.ID)
	if initial.Profile.Version != p.Version {
		return servicePreflight{}, errors.New("reviewed profile changed")
	}
	r := servicePreflight{PlanID: initial.Grant.PlanID, ProfileID: p.ID, ProfileVersion: p.Version, CheckedAt: time.Now().UTC(), DryRun: true, Outcome: "blocked", GrantID: initial.Grant.ID, ObservationID: initial.Observation.ID,
		Limits: []string{"Point-in-time check only; execution revalidates all gates and verifies recovery twice.", "No recovery, mount, export, configuration edit, approval, observation save or retry reservation is performed. SSH/sudo audit and bounded diagnostic lock files may be created.", "HTTP/TCP checks use the configured diagnostic endpoints. Dry-run does not pause an independent recovery scheduler."}}
	address, cred, targetErr := s.target(p)
	r.Address, r.SSHUser = address, cred.User
	r.add("target", targetErr == nil, "Registered address, credential and rootless owner must match")
	r.add("execution_enabled", provider.enabled, "Deployment service recovery execution flag")
	var policySnapshot automationConfig
	policyOK := false
	if provider.automation != nil {
		policy := provider.automation.get()
		policySnapshot = policy
		policyOK = policy.Enabled && !policy.Paused && policy.Mode == "autonomous" && policy.policyAuthorized() && policy.allows(core.Incident{Host: p.Resource.Host, Unit: p.Resource.Name}, time.Now().UTC()) == nil
	}
	r.add("execution_policy", policyOK, "Authorized autonomous policy, pause, host/unit scope and execution window")
	var observation core.ServiceObservation
	if targetErr == nil {
		var err error
		observation, err = s.inspectForAdmission(ctx, p.ID, "dry-run", true, nil)
		if err != nil {
			return r, err
		}
	}
	r.Observation = observation
	verified := observation.RuntimeVerified && observation.UID != nil && observation.Error == "" && observation.State != "unknown"
	r.add("live_observation", verified, "Detached live runtime, owner, UID, configuration and functional checks")
	action := core.RecoveryFailureAction(observation)
	r.Action = action
	// The temporary ID allows the pure evaluator to check freshness. It is not
	// persisted and cannot advance the watch-only failure counter.
	live := initial
	live.Observation = observation
	if verified {
		live.Observation.ID = "dry-run"
	}
	for _, c := range core.ServiceRecoveryConditions(live, time.Now().UTC()) {
		detail := c.Detail
		if c.Passed {
			detail = "Condition satisfied"
		}
		r.add(c.Code, c.Passed, detail)
	}
	r.add("credential_approval", targetErr == nil && initial.Grant.ConnectionUser == cred.User && initial.Grant.Address == address && initial.Grant.CredentialBinding == credentialBinding(cred), "Approval must bind the current SSH account, address and credential")
	supported := p.Resource.Kind == "rabbitmq-stream" && p.RabbitMQ != nil || p.Resource.Kind == "podman-container" || p.Resource.Kind == "nfs-mount" && p.NFS != nil && p.NFS.MountRecovery != nil
	r.add("provider", supported, "Supported bounded recovery: Podman start/restart; explicit NFS missing-mount; generation-bound RabbitMQ missing replica")
	if p.Resource.Kind == "rabbitmq-stream" {
		r.add("broker_privilege_policy", cred.User == "root" || p.RabbitMQ != nil && p.RabbitMQ.UseSudo, "Root SSH or explicit use_sudo policy required")
	}
	if p.Resource.Kind == "nfs-mount" {
		r.add("mount_privilege_policy", cred.User == "root" || p.NFS != nil && p.NFS.MountRecovery != nil && p.NFS.MountRecovery.UseSudo, "Mount requires root SSH or explicit use_sudo policy")
	}
	if policyOK && observation.ContainerName != "" && observation.ContainerName != p.Resource.Name {
		r.add("observed_policy_scope", provider.automation.get().allows(core.Incident{Host: p.Resource.Host, Unit: observation.ContainerName}, time.Now().UTC()) == nil, "Observed container name must also be permitted")
	}
	if targetErr == nil {
		runtime.preflightPermissions(ctx, &r, p, observation, cred)
	} else {
		r.Checks = append(r.Checks, servicePreflightCheck{"ssh", "skipped", "Target or credential unavailable"})
	}
	current := s.store.ServiceRecoveryView(p.ID)
	newAddress, newCred, e := s.target(p)
	if current.Profile.Version != p.Version || current.Observation.ID != initial.Observation.ID && p.Goal != nil || current.Grant != initial.Grant || current.Budget.Attempts != initial.Budget.Attempts || current.Budget.InFlightID != initial.Budget.InFlightID || current.Budget.LastAttemptAt != initial.Budget.LastAttemptAt || current.DependenciesReady != initial.DependenciesReady || e == nil && (newAddress != address || newCred != cred) || (targetErr == nil) != (e == nil) || provider.automation != nil && !reflect.DeepEqual(provider.automation.get(), policySnapshot) {
		return r, errors.New("profile, target, approval, recovery budget or execution policy changed; run dry-run again")
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	r.CompletedAt = time.Now().UTC()
	r.ObservationID = current.Observation.ID
	live.Budget = current.Budget
	live.Plan = current.Plan
	for _, c := range core.ServiceRecoveryConditions(live, r.CompletedAt) {
		for i := range r.Checks {
			if r.Checks[i].Code == c.Code {
				r.Checks[i].State = "failed"
				r.Checks[i].Detail = c.Detail
				if c.Passed {
					r.Checks[i].State = "passed"
					r.Checks[i].Detail = "Condition satisfied"
				}
			}
		}
	}
	if provider.automation != nil {
		for i := range r.Checks {
			if r.Checks[i].Code == "execution_policy" && provider.automation.get().allows(core.Incident{Host: p.Resource.Host, Unit: p.Resource.Name}, r.CompletedAt) != nil {
				r.Checks[i].State = "failed"
			}
		}
	}
	r.Eligible = len(r.Checks) > 0
	for _, c := range r.Checks {
		if c.State != "passed" {
			r.Eligible = false
		}
	}
	healthy := verified && observation.State == "normal" && observation.FunctionalState == "passed"
	if healthy {
		r.Outcome = "no_recovery_needed"
	} else if r.Eligible {
		r.Outcome = "eligible"
	}
	return r, nil
}

func (runtime *serviceRecoveryRuntime) preflightPermissions(ctx context.Context, r *servicePreflight, p core.ServiceProfile, o core.ServiceObservation, cred sshCredential) {
	elevate := cred.User != "root" && (p.Resource.Kind == "rabbitmq-stream" && p.RabbitMQ != nil && p.RabbitMQ.UseSudo || p.Resource.Mode == "rootful" || p.Resource.Kind == "nfs-mount" && p.NFS != nil && p.NFS.MountRecovery != nil && p.NFS.MountRecovery.UseSudo)
	plan := ""
	// Construct precisely the executor's command; send it only to sudo -l.
	deadline := time.Now().Add(15 * time.Second).Unix()
	if expiry := runtime.observer.store.ServiceRecoveryView(p.ID).Grant.ExpiresAt.Unix(); expiry > 0 && expiry < deadline {
		deadline = expiry
	}
	if p.Resource.Kind == "podman-container" && o.UID != nil && o.ContainerID != "" {
		action := r.Action
		if action == "" {
			for _, a := range []string{"restart", "start"} {
				if slices.Contains(p.Recovery.AllowedActions, a) {
					action = a
					break
				}
			}
		}
		if action != "" {
			plan = podmanRecoveryPlan(p, o.ContainerID, *o.UID, action, o, deadline)
		}
	} else if p.Resource.Kind == "nfs-mount" && p.NFS != nil && p.NFS.MountRecovery != nil && o.RecoveryIdentity() != "" {
		plan = nfsRecoveryPlan(p, o.RecoveryIdentity(), o, deadline)
	}
	if p.Resource.Kind == "rabbitmq-stream" && o.RabbitMQ != nil {
		v := runtime.observer.store.ServiceRecoveryView(p.ID)
		a := core.ServiceRecoveryAttempt{ID: "dry-run-not-executable", InstanceID: o.InstanceID}
		plan = rabbitMQPlan(p, "recover", rabbitMQRecoveryRequest(a, o, v.Grant.ID, deadline))
	}
	data, _ := json.Marshal(map[string]any{"elevate": elevate, "plan": plan})
	command := "python3 -c " + quoteServiceArg(servicePreflightScript) + " " + quoteServiceArg(base64.StdEncoding.EncodeToString(data))
	remote := runtime.observer.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	output, err := remote(ctx, r.Address, cred, command)
	var answer struct {
		SSHUser   string `json:"ssh_user"`
		SSHUID    *int   `json:"ssh_uid"`
		SudoPlan  string `json:"sudo_plan"`
		Effective *struct {
			User            string `json:"user"`
			UID             int    `json:"uid"`
			Podman          bool   `json:"podman"`
			Mount           bool   `json:"mount"`
			MountNFS        bool   `json:"mount_nfs"`
			MountCapability bool   `json:"mount_capability"`
		} `json:"effective"`
	}
	ok := err == nil && len(output) < 4096 && json.Unmarshal(output, &answer) == nil && answer.SSHUser == cred.User && answer.SSHUID != nil && *answer.SSHUID >= 0 && (cred.User == "root") == (*answer.SSHUID == 0)
	r.add("ssh", ok, "SSH authentication and connection account verified with a fixed read-only probe")
	effective := ok && answer.Effective != nil
	if effective {
		expected := cred.User
		if elevate {
			expected = "root"
		}
		effective = answer.Effective.User == expected && (expected == "root") == (answer.Effective.UID == 0)
		if p.Resource.Kind == "podman-container" {
			effective = effective && answer.Effective.Podman && o.UID != nil && answer.Effective.UID == *o.UID
		}
		if p.Resource.Kind == "rabbitmq-stream" {
			effective = effective && answer.Effective.UID == 0 && core.ValidRabbitMQIdentity(p, o)
		}
		if p.Resource.Kind == "nfs-mount" {
			effective = effective && answer.Effective.UID == 0 && answer.Effective.Mount && answer.Effective.MountNFS && answer.Effective.MountCapability
		}
	}
	r.add("execution_identity", effective, "Effective owner/UID, runtime tools and NFS CAP_SYS_ADMIN; no recovery command executed")
	if elevate {
		state := answer.SudoPlan
		if !ok || plan == "" || state != "passed" && state != "failed" {
			state = "unknown"
		}
		r.Checks = append(r.Checks, servicePreflightCheck{"sudo_authorization", state, "sudo -n -l queried the exact generated plan without executing it; argument-sensitive policies must pass again at execution"})
	}
}
