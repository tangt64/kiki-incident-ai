package core

import (
	"errors"
	"time"
)

var ErrStaleServiceObservation = errors.New("service profile, node or newer observation changed while inspecting")

type ServiceCheckResult struct {
	Kind       string    `json:"kind"`
	From       string    `json:"from"`
	State      string    `json:"state"` // passed, failed, unknown, skipped
	Detail     string    `json:"detail,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	At         time.Time `json:"at"`
}

type ServiceFinding struct {
	Code   string `json:"code"`
	Area   string `json:"area"`  // runtime, configuration, permissions, network
	State  string `json:"state"` // passed, failed, unknown, skipped
	Detail string `json:"detail"`
}

type ServiceObservation struct {
	RabbitMQ           *RabbitMQObservation `json:"rabbitmq,omitempty"`
	RecoveryScopeID    string               `json:"recovery_scope_id,omitempty"`
	NFSMountTargetID   string               `json:"nfs_mount_target_id,omitempty"`
	MountRecoveryReady bool                 `json:"mount_recovery_ready,omitempty"`
	ConfigurationState string               `json:"configuration_state,omitempty"` // valid, drift, invalid, unknown
	Findings           []ServiceFinding     `json:"findings,omitempty"`
	Purpose            string               `json:"purpose,omitempty"` // watch (default), preflight, verification
	ID                 string               `json:"id"`
	ProfileID          string               `json:"profile_id"`
	ProfileVersion     string               `json:"profile_version"`
	Resource           ResourceRef          `json:"resource"`
	ResourceKey        string               `json:"resource_key"`
	Address            string               `json:"address"`
	At                 time.Time            `json:"at"` // request start, used to reject out-of-order results
	CompletedAt        time.Time            `json:"completed_at"`
	State              string               `json:"state"` // normal, starting, unhealthy, stopped, missing, unknown
	RuntimeState       string               `json:"runtime_state,omitempty"`
	ExitCode           int                  `json:"exit_code"`
	StartedAt          time.Time            `json:"started_at,omitempty"`
	FunctionalState    string               `json:"functional_state"` // passed, failed, unknown, not_configured, skipped
	ExpectedState      string               `json:"expected_state"`
	Owner              string               `json:"owner,omitempty"`
	UID                *int                 `json:"uid,omitempty"`
	RuntimeVerified    bool                 `json:"runtime_verified"`
	ContainerID        string               `json:"container_id,omitempty"`
	InstanceID         string               `json:"instance_id,omitempty"` // provider-neutral runtime generation
	ContainerName      string               `json:"container_name,omitempty"`
	HealthStatus       string               `json:"health_status,omitempty"`
	HealthCheckedAt    time.Time            `json:"health_checked_at,omitempty"`
	Checks             []ServiceCheckResult `json:"checks,omitempty"`
	Evidence           []Evidence           `json:"evidence,omitempty"`
	Limits             []string             `json:"limits,omitempty"`
	Error              string               `json:"error,omitempty"`
	Stale              bool                 `json:"stale"` // derived for cached summaries, history retains original facts
}

func (v ServiceObservation) RecoveryIdentity() string {
	if v.Resource.Kind == "nfs-mount" {
		return v.RecoveryScopeID
	}
	return v.InstanceIdentity()
}

func (v ServiceObservation) InstanceIdentity() string {
	if v.InstanceID != "" {
		return v.InstanceID
	}
	return v.ContainerID // compatibility with phase 2 observations
}

func cloneServiceObservation(v ServiceObservation) ServiceObservation {
	if v.RabbitMQ != nil {
		r := *v.RabbitMQ
		r.Members = append([]string(nil), r.Members...)
		r.Running = append([]string(nil), r.Running...)
		v.RabbitMQ = &r
	}
	v.Checks = append([]ServiceCheckResult(nil), v.Checks...)
	v.Findings = append([]ServiceFinding(nil), v.Findings...)
	v.Evidence = append([]Evidence(nil), v.Evidence...)
	v.Limits = append([]string(nil), v.Limits...)
	if v.UID != nil {
		uid := *v.UID
		v.UID = &uid
	}
	return v
}

func (s *Store) ServiceProfile(id string) (ServiceProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.ServiceProfiles {
		if p.ID == id {
			return cloneProfile(p), true
		}
	}
	return ServiceProfile{}, false
}

func (s *Store) SaveServiceObservation(v ServiceObservation) (ServiceObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	valid := false
	for _, p := range s.state.ServiceProfiles {
		if p.ID == v.ProfileID && p.Version == v.ProfileVersion && p.Resource == v.Resource {
			valid = true
			break
		}
	}
	registered := false
	for _, n := range s.state.RegisteredNodes {
		if n.Host == v.Resource.Host && n.Address == v.Address && n.Address != "" {
			registered = true
		}
	}
	if !valid || !registered || s.state.RemovedNodes[v.Resource.Host] {
		return ServiceObservation{}, ErrStaleServiceObservation
	}
	if v.At.IsZero() || v.CompletedAt.Before(v.At) || v.ResourceKey != v.Resource.Key() {
		return ServiceObservation{}, errors.New("observation identity and timestamps required")
	}
	switch v.State {
	case "normal", "starting", "unhealthy", "stopped", "missing", "unknown":
	default:
		return ServiceObservation{}, errors.New("invalid service observation state")
	}
	for i := len(s.state.ServiceObservations) - 1; i >= 0; i-- {
		old := s.state.ServiceObservations[i]
		if old.ProfileID == v.ProfileID && old.ProfileVersion == v.ProfileVersion && old.At.After(v.At) {
			return ServiceObservation{}, ErrStaleServiceObservation
		}
	}
	old := s.state.ServiceObservations
	oldBudgets := s.state.ServiceRecoveryBudgets
	v.ID = newID("service-check-")
	v = cloneServiceObservation(v)
	s.state.ServiceObservations = append(append([]ServiceObservation(nil), old...), v)
	if len(s.state.ServiceObservations) > 1000 {
		s.state.ServiceObservations = s.state.ServiceObservations[len(s.state.ServiceObservations)-1000:]
	}
	s.updateServiceRecoveryBudget(v)
	if err := s.save(); err != nil {
		s.state.ServiceObservations = old
		s.state.ServiceRecoveryBudgets = oldBudgets
		return ServiceObservation{}, err
	}
	return cloneServiceObservation(v), nil
}

func (s *Store) ServiceObservations(profileID string, limit int) []ServiceObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 100 {
		limit = 20
	}
	out := []ServiceObservation{}
	for i := len(s.state.ServiceObservations) - 1; i >= 0 && len(out) < limit; i-- {
		v := s.state.ServiceObservations[i]
		if profileID == "" || v.ProfileID == profileID {
			out = append(out, cloneServiceObservation(v))
		}
	}
	return out
}

// Only observations of current profile revisions and current node addresses are
// returned as live summaries. History remains available separately.
func (s *Store) LatestServiceObservations(host string) []ServiceObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	profiles := map[string]ServiceProfile{}
	for _, p := range s.state.ServiceProfiles {
		if host == "" || p.Resource.Host == host {
			profiles[p.ID] = p
		}
	}
	addresses := map[string]string{}
	for _, n := range s.state.RegisteredNodes {
		addresses[n.Host] = n.Address
	}
	seen := map[string]bool{}
	out := []ServiceObservation{}
	for i := len(s.state.ServiceObservations) - 1; i >= 0; i-- {
		v := s.state.ServiceObservations[i]
		p, ok := profiles[v.ProfileID]
		if !ok || seen[v.ProfileID] || s.state.RemovedNodes[v.Resource.Host] || p.Version != v.ProfileVersion || p.Resource != v.Resource || addresses[v.Resource.Host] != v.Address {
			continue
		}
		seen[v.ProfileID] = true
		if time.Since(v.CompletedAt) > 3*time.Minute {
			v.Stale = true
			v.State, v.FunctionalState = "unknown", "unknown"
			if v.ConfigurationState != "" {
				v.ConfigurationState = "unknown"
			}
		}
		out = append(out, cloneServiceObservation(v))
	}
	return out
}
