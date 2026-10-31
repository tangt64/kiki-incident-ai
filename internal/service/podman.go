package service

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type IndexedCheck struct {
	Index  int                     `json:"index"`
	Result core.ServiceCheckResult `json:"result"`
}

// Snapshot deliberately excludes environment, commands, labels and health log output.
type PodmanSnapshot struct {
	Owner            string         `json:"owner"`
	UID              int            `json:"uid"`
	Rootless         bool           `json:"rootless"`
	RuntimeVerified  bool           `json:"runtime_verified"`
	Missing          bool           `json:"missing"`
	ContainerID      string         `json:"container_id"`
	Name             string         `json:"name"`
	Status           string         `json:"status"`
	ExitCode         int            `json:"exit_code"`
	StartedAt        time.Time      `json:"started_at"`
	HealthConfigured bool           `json:"health_configured"`
	HealthStatus     string         `json:"health_status"`
	HealthCheckedAt  time.Time      `json:"health_checked_at"`
	NodeChecks       []IndexedCheck `json:"node_checks"`
	Error            string         `json:"error"`
}
type SnapshotReader func(context.Context, core.ServiceProfile) (PodmanSnapshot, error)
type ProbeFunc func(context.Context, core.ServiceCheck) core.ServiceCheckResult
type PodmanObserver struct {
	Read  SnapshotReader
	Probe ProbeFunc
	Now   func() time.Time
}

var containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (o PodmanObserver) Observe(ctx context.Context, input core.ServiceProfile) (Observation, error) {
	p, err := core.NormalizedServiceProfile(input)
	if err != nil {
		return Observation{}, err
	}
	if p.Resource.Kind != "podman-container" {
		return Observation{}, errors.New("unsupported observer resource")
	}
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	v := Observation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), At: now, State: "unknown", FunctionalState: "unknown", ExpectedState: p.ExpectedState}
	finish := func() Observation {
		v.CompletedAt = time.Now().UTC()
		if o.Now != nil {
			v.CompletedAt = o.Now().UTC()
		}
		v.Evidence = []core.Evidence{{Time: v.CompletedAt, Source: "service-observation", Message: "Podman owner=" + p.Resource.Owner + " mode=" + p.Resource.Mode + " container=" + p.Resource.Name + " runtime=" + v.RuntimeState + " state=" + v.State + " function=" + v.FunctionalState}}
		return v
	}
	if o.Read == nil {
		v.Error = "Podman snapshot reader is unavailable"
		return finish(), nil
	}
	s, err := o.Read(ctx, p)
	if err != nil || s.Error != "" {
		v.Error = "Podman collection failed; verify SSH, identity, runtime directory and permissions"
		return finish(), nil
	}
	if !s.RuntimeVerified || s.Owner != p.Resource.Owner || s.UID < 0 || s.Rootless != (p.Resource.Mode == "rootless") || s.Rootless && s.UID == 0 || !s.Rootless && s.UID != 0 {
		v.Error = "Podman execution identity or runtime mode mismatch"
		return finish(), nil
	}
	v.Owner = s.Owner
	uid := s.UID
	v.UID = &uid
	v.RuntimeVerified = true
	if s.Missing {
		v.State = "missing"
		v.FunctionalState = "skipped"
		return finish(), nil
	}
	if !containerID.MatchString(s.ContainerID) || s.Name != p.Resource.Name && s.ContainerID != p.Resource.Name {
		v.Error = "Podman returned a different or invalid container identity"
		return finish(), nil
	}
	v.ContainerID, v.ContainerName, v.RuntimeState = s.ContainerID, s.Name, s.Status
	v.InstanceID = s.ContainerID
	v.ExitCode, v.StartedAt = s.ExitCode, s.StartedAt
	v.HealthStatus, v.HealthCheckedAt = s.HealthStatus, s.HealthCheckedAt
	running := s.Status == "running"
	switch s.Status {
	case "running":
		v.State = "normal"
	case "created", "exited", "stopped", "paused", "dead":
		v.State = "stopped"
	case "restarting", "stopping", "configured":
		v.State = "starting"
	default:
		v.Error = "Podman container runtime state is unknown"
		return finish(), nil
	}
	if p.ExpectedState == "stopped" {
		v.FunctionalState = "skipped"
		if s.Status == "exited" || s.Status == "stopped" || s.Status == "created" {
			v.State = "normal"
		} else if running {
			v.State = "unhealthy"
		}
		v.Limits = append(v.Limits, "Functional probes are skipped for a profile expecting a stopped container")
		return finish(), nil
	}
	if !running {
		v.FunctionalState = "skipped"
		for _, check := range p.Checks {
			v.Checks = append(v.Checks, core.ServiceCheckResult{Kind: check.Kind, From: check.From, State: "skipped", At: now, Detail: "container is not running"})
		}
		return finish(), nil
	}
	grace := !s.StartedAt.IsZero() && !s.StartedAt.After(now.Add(5*time.Second)) && now.Sub(s.StartedAt) < time.Duration(p.StartupGraceSeconds)*time.Second
	checks := append([]core.ServiceCheck(nil), p.Checks...)
	hasHealth := false
	for _, c := range checks {
		hasHealth = hasHealth || c.Kind == "runtime-health"
	}
	if s.HealthConfigured && !hasHealth {
		checks = append(checks, core.ServiceCheck{Kind: "runtime-health", From: "node", TimeoutSeconds: 5})
	}
	for index, check := range checks {
		result := core.ServiceCheckResult{Kind: check.Kind, From: check.From, State: "unknown", At: now, Detail: "probe unavailable"}
		if check.Kind == "runtime-health" {
			result.Detail = "cached Podman health result is absent or stale"
			fresh := !s.HealthCheckedAt.IsZero() && !s.HealthCheckedAt.After(now.Add(5*time.Second)) && now.Sub(s.HealthCheckedAt) <= time.Duration(p.HealthMaxAgeSeconds)*time.Second && (s.StartedAt.IsZero() || !s.HealthCheckedAt.Before(s.StartedAt))
			if s.HealthConfigured && fresh {
				switch s.HealthStatus {
				case "healthy":
					result.State = "passed"
					result.Detail = "fresh Podman health result"
				case "unhealthy":
					result.State = "failed"
					result.Detail = "Podman reported unhealthy"
				case "starting":
					result.Detail = "Podman health is starting"
				}
			}
		} else if check.From == "controller" && o.Probe != nil {
			result = o.Probe(ctx, check)
		} else if check.From == "node" {
			for _, r := range s.NodeChecks {
				if r.Index == index {
					result = r.Result
					break
				}
			}
		}
		result.Kind, result.From = check.Kind, check.From
		if result.At.IsZero() {
			result.At = now
		}
		switch result.State {
		case "passed", "failed", "unknown", "skipped":
		default:
			result.State = "unknown"
			result.Detail = "invalid probe result"
		}
		if result.State == "skipped" {
			result.State = "unknown"
		}
		v.Checks = append(v.Checks, result)
	}
	v.FunctionalState = "not_configured"
	if len(v.Checks) > 0 {
		v.FunctionalState = "passed"
		for _, r := range v.Checks {
			if r.State == "failed" {
				v.FunctionalState = "failed"
				break
			}
			if r.State != "passed" {
				v.FunctionalState = "unknown"
			}
		}
	} else {
		v.Limits = append(v.Limits, "Only container runtime state was checked; application health is unverified")
	}
	if v.FunctionalState == "failed" {
		v.State = "unhealthy"
	} else if v.FunctionalState == "unknown" {
		v.State = "unknown"
	}
	if grace {
		v.State = "starting"
		v.Limits = append(v.Limits, "Startup grace period is active")
	}
	if strings.EqualFold(s.HealthStatus, "starting") && !grace {
		v.Limits = append(v.Limits, "Podman health has not completed startup")
	}
	return finish(), nil
}
