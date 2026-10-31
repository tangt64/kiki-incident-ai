package core

import (
	"errors"
	"slices"
	"time"
)

// Grants bind human authorization to a profile revision and an observed instance.
// CredentialBinding is an opaque digest; callers must not expose it in API views.
type ServiceRecoveryGrant struct {
	PlanID            string    `json:"plan_id,omitempty"`
	ID                string    `json:"id"`
	ProfileID         string    `json:"profile_id"`
	ProfileVersion    string    `json:"profile_version"`
	ObservationID     string    `json:"observation_id"`
	ResourceKey       string    `json:"resource_key"`
	Address           string    `json:"address"`
	InstanceID        string    `json:"instance_id"`
	UID               int       `json:"uid"`
	ConnectionUser    string    `json:"connection_user"`
	CredentialBinding string    `json:"credential_binding,omitempty"`
	ApprovedBy        string    `json:"approved_by"`
	ApprovedAt        time.Time `json:"approved_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	RevokedAt         time.Time `json:"revoked_at,omitempty"`
	RevokedBy         string    `json:"revoked_by,omitempty"`
}
type ServiceRecoveryBudget struct {
	ResourceKey       string    `json:"resource_key"`
	ProfileVersion    string    `json:"profile_version"`
	InstanceID        string    `json:"instance_id"`
	Failures          int       `json:"failures"`
	Attempts          int       `json:"attempts"`
	LastObservationAt time.Time `json:"last_observation_at"`
	LastAttemptAt     time.Time `json:"last_attempt_at,omitempty"`
	HealthySince      time.Time `json:"healthy_since,omitempty"`
	HealthyCount      int       `json:"healthy_count"`
	InFlightID        string    `json:"in_flight_id,omitempty"`
}
type ServiceRecoveryAttempt struct {
	PlanID           string      `json:"plan_id,omitempty"`
	ID               string      `json:"id"`
	ProfileID        string      `json:"profile_id"`
	ProfileVersion   string      `json:"profile_version"`
	Resource         ResourceRef `json:"resource"`
	ResourceKey      string      `json:"resource_key"`
	GrantID          string      `json:"grant_id"`
	Address          string      `json:"address"`
	InstanceID       string      `json:"instance_id"`
	UID              int         `json:"uid"`
	ConnectionUser   string      `json:"connection_user"`
	Action           string      `json:"action"`
	Number           int         `json:"number"`
	State            string      `json:"state"` // reserved, executing, verifying, verified, failed, interrupted
	At               time.Time   `json:"at"`
	CompletedAt      time.Time   `json:"completed_at,omitempty"`
	BeforeID         string      `json:"before_id"`
	VerificationIDs  []string    `json:"verification_ids,omitempty"`
	CommandSucceeded bool        `json:"command_succeeded"`
	Reason           string      `json:"reason,omitempty"`
}
type ServiceRecoveryView struct {
	Plan              *AnalysisJob          `json:"plan,omitempty"`
	Profile           ServiceProfile        `json:"profile"`
	Observation       ServiceObservation    `json:"observation"`
	Budget            ServiceRecoveryBudget `json:"budget"`
	Grant             ServiceRecoveryGrant  `json:"grant"`
	DependenciesReady bool                  `json:"dependencies_ready"`
}

func RecoveryFailureAction(v ServiceObservation) string {
	if v.Resource.Kind == "rabbitmq-stream" {
		if v.RuntimeVerified && v.UID != nil && *v.UID == 0 && v.Error == "" && v.State == "unhealthy" && v.FunctionalState == "failed" && v.ConfigurationState == "valid" && v.InstanceID != "" && v.RabbitMQ != nil && v.RabbitMQ.StreamID != "" && v.RabbitMQ.TargetNode != "" && v.RabbitMQ.RecoveryReady {
			return "add_replica"
		}
		return ""
	}
	if v.Resource.Kind == "nfs-mount" {
		if v.RuntimeVerified && v.RecoveryScopeID != "" && v.NFSMountTargetID != "" && v.UID != nil && v.Error == "" && v.State == "missing" && v.RuntimeState == "unmounted" && v.ExpectedState == "mounted" && v.ConfigurationState == "valid" && v.MountRecoveryReady {
			return "mount"
		}
		return ""
	}
	if v.Resource.Kind == "nfs-export" {
		return ""
	}
	if !v.RuntimeVerified || v.RecoveryIdentity() == "" || v.UID == nil || v.Error != "" {
		return ""
	}
	if v.State == "stopped" && (v.RuntimeState == "exited" || v.RuntimeState == "stopped" || v.RuntimeState == "created") {
		return "start"
	}
	if v.State == "unhealthy" && v.RuntimeState == "running" && v.FunctionalState == "failed" {
		return "restart"
	}
	return ""
}
func FreshServiceObservation(v ServiceObservation, now time.Time) bool {
	return v.ID != "" && !v.Stale && !v.At.IsZero() && !v.CompletedAt.Before(v.At) && !v.CompletedAt.After(now.Add(5*time.Second)) && now.Sub(v.At) <= 3*time.Minute
}
func grantMatches(v ServiceRecoveryView, now time.Time) bool {
	p, o, g := v.Profile, v.Observation, v.Grant
	return g.ID != "" && g.ProfileID == p.ID && g.ProfileVersion == p.Version && g.ResourceKey == p.Resource.Key() && g.Address == o.Address && g.InstanceID == o.RecoveryIdentity() && o.UID != nil && g.UID == *o.UID && g.ApprovedBy != "" && !g.ApprovedAt.IsZero() && !g.ApprovedAt.After(now) && now.Before(g.ExpiresAt) && g.RevokedAt.IsZero()
}

// EvaluateServiceRecovery has no remote/runtime calls. Providers still have to
// acquire the target gate, revalidate live identity and check deployment policy.
// RecoveryCondition is shared by execution eligibility and detached preflight.
type RecoveryCondition struct {
	Code   string `json:"code"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

func ServiceRecoveryConditions(v ServiceRecoveryView, now time.Time) []RecoveryCondition {
	p, o, b := v.Profile, v.Observation, v.Budget
	action := RecoveryFailureAction(o)
	return []RecoveryCondition{
		{"profile", p.Mode == "autonomous" && p.Recovery.Enabled && p.ObservationEnabled && (p.ExpectedState == "running" || p.Resource.Kind == "nfs-mount" && p.ExpectedState == "mounted" || p.Resource.Kind == "rabbitmq-stream" && p.ExpectedState == "replicated"), "profile recovery is disabled"},
		{"observation", FreshServiceObservation(o, now) && o.ProfileVersion == p.Version && o.Resource == p.Resource, "fresh current observation required"},
		{"action", action != "" && slices.Contains(p.Recovery.AllowedActions, action) && (p.Resource.Kind != "rabbitmq-stream" || ValidRabbitMQIdentity(p, o)), "observed failure has no allowed recovery action"},
		{"goal_plan", p.Goal == nil || v.Plan != nil && v.Plan.ID == v.Grant.PlanID && v.Plan.Plan != nil && v.Plan.Plan.Action == action && goalEvidenceReady(p, o), "current approved goal plan and safe live evidence required"},
		{"approval", grantMatches(v, now), "current instance approval required"},
		{"dependencies", v.DependenciesReady, "dependency health is not verified"},
		{"in_flight", b.InFlightID == "", "resource recovery already in progress"},
		{"threshold", b.ProfileVersion == p.Version && b.InstanceID == o.RecoveryIdentity() && b.Failures >= p.Recovery.FailureThreshold && !b.LastObservationAt.IsZero() && now.Sub(b.LastObservationAt) <= 3*time.Minute, "consecutive failure threshold not met"},
		{"attempt_limit", b.Attempts < p.Recovery.MaxAttempts, "recovery attempt limit reached"},
		{"cooldown", b.LastAttemptAt.IsZero() || now.Sub(b.LastAttemptAt) >= time.Duration(p.Recovery.CooldownSeconds)*time.Second, "recovery cooldown is active"},
	}
}
func EvaluateServiceRecovery(v ServiceRecoveryView, now time.Time) (string, error) {
	for _, check := range ServiceRecoveryConditions(v, now) {
		if !check.Passed {
			return "", errors.New(check.Detail)
		}
	}
	return RecoveryFailureAction(v.Observation), nil
}

func (s *Store) recoveryViewLocked(id string, now time.Time) ServiceRecoveryView {
	v := ServiceRecoveryView{DependenciesReady: true}
	for _, p := range s.state.ServiceProfiles {
		if p.ID == id {
			v.Profile = cloneProfile(p)
			break
		}
	}
	p := v.Profile
	for i := len(s.state.ServiceObservations) - 1; i >= 0; i-- {
		o := s.state.ServiceObservations[i]
		if o.ProfileID == id && o.ProfileVersion == p.Version && o.Resource == p.Resource {
			v.Observation = cloneServiceObservation(o)
			break
		}
	}
	registered := false
	for _, n := range s.state.RegisteredNodes {
		if n.Host == p.Resource.Host && n.Address == v.Observation.Address {
			registered = true
		}
	}
	if !registered || s.state.RemovedNodes[p.Resource.Host] {
		v.Observation = ServiceObservation{}
	}
	v.Budget = s.state.ServiceRecoveryBudgets[p.Resource.Key()]
	for i := len(s.state.ServiceRecoveryGrants) - 1; i >= 0; i-- {
		g := s.state.ServiceRecoveryGrants[i]
		if g.ProfileID == id {
			v.Grant = g
			break
		}
	}
	for _, dep := range p.Dependencies {
		found := false
		for _, dp := range s.state.ServiceProfiles {
			if dp.ID != dep {
				continue
			}
			for i := len(s.state.ServiceObservations) - 1; i >= 0; i-- {
				o := s.state.ServiceObservations[i]
				if o.ProfileID != dep || o.ProfileVersion != dp.Version || o.Resource != dp.Resource {
					continue
				}
				addressOK := false
				for _, n := range s.state.RegisteredNodes {
					if n.Host == dp.Resource.Host && n.Address == o.Address {
						addressOK = true
					}
				}
				found = addressOK && !s.state.RemovedNodes[dp.Resource.Host] && FreshServiceObservation(o, now) && o.State == "normal" && o.FunctionalState == "passed"
				break
			}
			break
		}
		if !found {
			v.DependenciesReady = false
		}
	}
	if p.Goal != nil {
		v.Plan, _ = s.goalPlanLocked(v, v.Grant.PlanID, false, now)
	}
	return v
}
func (s *Store) ServiceRecoveryView(id string) ServiceRecoveryView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryViewLocked(id, time.Now().UTC())
}

// ServiceRecoveryApprovals is a cache-only audit view. Never expose the opaque
// credential binding used internally to authorize execution.
func (s *Store) ServiceRecoveryApprovals(profileID string, limit int) []ServiceRecoveryGrant {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 100 {
		limit = 20
	}
	out := []ServiceRecoveryGrant{}
	for i := len(s.state.ServiceRecoveryGrants) - 1; i >= 0 && len(out) < limit; i-- {
		g := s.state.ServiceRecoveryGrants[i]
		if g.ProfileID != profileID {
			continue
		}
		g.CredentialBinding = ""
		out = append(out, g)
	}
	return out
}

func (s *Store) GrantServiceRecovery(g ServiceRecoveryGrant) (ServiceRecoveryGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	v := s.recoveryViewLocked(g.ProfileID, now)
	p, o := v.Profile, v.Observation
	if p.Goal != nil {
		if _, err := s.goalPlanLocked(v, g.PlanID, true, now); err != nil {
			return ServiceRecoveryGrant{}, err
		}
	} else if g.PlanID != "" {
		return ServiceRecoveryGrant{}, errors.New("plan approval requires a goal profile")
	}
	if p.Resource.Kind == "rabbitmq-stream" && (!ValidRabbitMQIdentity(p, o) || !(HealthyRabbitMQObservation(p, o) || RecoveryFailureAction(o) == "add_replica")) {
		return ServiceRecoveryGrant{}, errors.New("RabbitMQ approval requires healthy or explicitly recoverable stream evidence")
	}
	if p.Resource.Kind == "nfs-mount" && !(o.State == "normal" && o.FunctionalState == "passed" && o.ConfigurationState == "valid" || RecoveryFailureAction(o) == "mount") {
		return ServiceRecoveryGrant{}, errors.New("NFS approval requires healthy mounted or safely recoverable missing state")
	}
	if p.Mode != "autonomous" || !p.Recovery.Enabled || !FreshServiceObservation(o, now) || !o.RuntimeVerified || o.UID == nil || o.RecoveryIdentity() == "" || o.Error != "" || g.ProfileVersion != p.Version || g.ObservationID != o.ID || g.ResourceKey != p.Resource.Key() || g.InstanceID != o.RecoveryIdentity() || g.Address != o.Address || g.UID != *o.UID || g.CredentialBinding == "" || g.ConnectionUser == "" || g.ApprovedBy == "" || g.ExpiresAt.Sub(now) < time.Minute || g.ExpiresAt.Sub(now) > 24*time.Hour {
		return ServiceRecoveryGrant{}, errors.New("approval requires a current verified instance, matching target and a 1 minute..24 hour expiry")
	}
	for _, other := range s.state.ServiceRecoveryGrants {
		if other.ProfileID != g.ProfileID && other.RevokedAt.IsZero() && now.Before(other.ExpiresAt) && other.Address == g.Address && other.InstanceID == g.InstanceID && (other.UID == g.UID || p.Resource.Kind == "nfs-mount") {
			return ServiceRecoveryGrant{}, errors.New("runtime instance already has an approved recovery profile")
		}
	}
	g.ID = newID("service-grant-")
	g.ApprovedAt = now
	g.RevokedAt = time.Time{}
	g.RevokedBy = ""
	old := s.state.ServiceRecoveryGrants
	s.state.ServiceRecoveryGrants = append(append([]ServiceRecoveryGrant(nil), old...), g)
	if len(s.state.ServiceRecoveryGrants) > 1000 {
		s.state.ServiceRecoveryGrants = s.state.ServiceRecoveryGrants[len(s.state.ServiceRecoveryGrants)-1000:]
	}
	if err := s.save(); err != nil {
		s.state.ServiceRecoveryGrants = old
		return ServiceRecoveryGrant{}, err
	}
	return g, nil
}
func (s *Store) RevokeServiceRecovery(id, actor string, expectedGrant ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.state.ServiceRecoveryGrants) - 1; i >= 0; i-- {
		if s.state.ServiceRecoveryGrants[i].ProfileID == id {
			old := s.state.ServiceRecoveryGrants[i]
			if len(expectedGrant) > 0 && expectedGrant[0] != old.ID {
				return ErrStaleServiceObservation
			}
			g := old
			g.RevokedAt = time.Now().UTC()
			g.RevokedBy = actor
			s.state.ServiceRecoveryGrants[i] = g
			if err := s.save(); err != nil {
				s.state.ServiceRecoveryGrants[i] = old
				return err
			}
			return nil
		}
	}
	return errors.New("recovery approval not found")
}

func copyRecoveryBudgets(in map[string]ServiceRecoveryBudget) map[string]ServiceRecoveryBudget {
	out := make(map[string]ServiceRecoveryBudget, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Store) revokeServiceGrantsLocked(profileID, reason string) {
	old := s.state.ServiceRecoveryGrants
	s.state.ServiceRecoveryGrants = append([]ServiceRecoveryGrant(nil), old...)
	for i, g := range s.state.ServiceRecoveryGrants {
		if g.ProfileID == profileID && g.RevokedAt.IsZero() {
			g.RevokedAt = time.Now().UTC()
			g.RevokedBy = reason
			s.state.ServiceRecoveryGrants[i] = g
		}
	}
}

// Only ordinary observation samples advance the threshold. Preflight and
// verification probes cannot manufacture failures or reopen the retry budget.
func (s *Store) updateServiceRecoveryBudget(o ServiceObservation) {
	if o.Purpose != "" && o.Purpose != "watch" {
		return
	}
	var p ServiceProfile
	for _, v := range s.state.ServiceProfiles {
		if v.ID == o.ProfileID {
			p = v
			break
		}
	}
	if p.Mode != "autonomous" || !p.Recovery.Enabled {
		return
	}
	key := p.Resource.Key()
	b := s.state.ServiceRecoveryBudgets[key]
	if !b.LastObservationAt.IsZero() && !o.At.After(b.LastObservationAt) {
		return
	}
	if b.ProfileVersion != p.Version || b.InstanceID != o.RecoveryIdentity() || o.At.Sub(b.LastObservationAt) > 3*time.Minute {
		b.Failures = 0
		b.HealthySince = time.Time{}
		b.HealthyCount = 0
	}
	b.ResourceKey, b.ProfileVersion, b.InstanceID = key, p.Version, o.RecoveryIdentity()
	b.LastObservationAt = o.At
	if RecoveryFailureAction(o) != "" {
		b.Failures++
		b.HealthyCount = 0
		b.HealthySince = time.Time{}
	} else {
		b.Failures = 0
		if o.State == "normal" && o.FunctionalState == "passed" && o.RuntimeVerified && o.Error == "" {
			if b.HealthySince.IsZero() {
				b.HealthySince = o.CompletedAt
			}
			b.HealthyCount++
			cooldown := time.Duration(p.Recovery.CooldownSeconds) * time.Second
			if b.InFlightID == "" && b.HealthyCount >= 2 && o.CompletedAt.Sub(b.HealthySince) >= cooldown && o.CompletedAt.Sub(b.LastAttemptAt) >= cooldown {
				b.Attempts = 0
			}
		} else {
			b.HealthyCount = 0
			b.HealthySince = time.Time{}
		}
	}
	s.state.ServiceRecoveryBudgets = copyRecoveryBudgets(s.state.ServiceRecoveryBudgets)
	s.state.ServiceRecoveryBudgets[key] = b
}
func cloneRecoveryAttempt(a ServiceRecoveryAttempt) ServiceRecoveryAttempt {
	a.VerificationIDs = append([]string(nil), a.VerificationIDs...)
	return a
}
func (s *Store) ServiceRecoveryAttempts(id string, limit int) []ServiceRecoveryAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 100 {
		limit = 20
	}
	out := []ServiceRecoveryAttempt{}
	for i := len(s.state.ServiceRecoveryAttempts) - 1; i >= 0 && len(out) < limit; i-- {
		a := s.state.ServiceRecoveryAttempts[i]
		if id == "" || a.ProfileID == id {
			out = append(out, cloneRecoveryAttempt(a))
		}
	}
	return out
}

func (s *Store) ReserveServiceRecovery(id, version, observationID, grantID, binding string) (ServiceRecoveryAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	v := s.recoveryViewLocked(id, now)
	action, err := EvaluateServiceRecovery(v, now)
	if err != nil {
		return ServiceRecoveryAttempt{}, err
	}
	if v.Profile.Version != version || v.Observation.ID != observationID || v.Grant.ID != grantID || v.Grant.CredentialBinding != binding {
		return ServiceRecoveryAttempt{}, ErrStaleServiceObservation
	}
	b := v.Budget
	a := ServiceRecoveryAttempt{ID: newID("service-recovery-"), ProfileID: id, ProfileVersion: version, Resource: v.Profile.Resource, ResourceKey: v.Profile.Resource.Key(), GrantID: grantID, Address: v.Observation.Address, InstanceID: v.Observation.RecoveryIdentity(), UID: *v.Observation.UID, ConnectionUser: v.Grant.ConnectionUser, Action: action, Number: b.Attempts + 1, State: "reserved", At: now, BeforeID: observationID}
	a.PlanID = v.Grant.PlanID
	oldA, oldB := s.state.ServiceRecoveryAttempts, s.state.ServiceRecoveryBudgets
	b.Attempts++
	b.Failures = 0
	b.InFlightID = a.ID
	b.LastAttemptAt = now
	b.HealthyCount = 0
	b.HealthySince = time.Time{}
	s.state.ServiceRecoveryBudgets = copyRecoveryBudgets(oldB)
	s.state.ServiceRecoveryBudgets[a.ResourceKey] = b
	s.state.ServiceRecoveryAttempts = append(append([]ServiceRecoveryAttempt(nil), oldA...), a)
	// Never evict active attempts; capacity failure must precede any remote write.
	if len(s.state.ServiceRecoveryAttempts) > 1000 {
		index := -1
		for i, x := range s.state.ServiceRecoveryAttempts {
			if x.State != "reserved" && x.State != "executing" && x.State != "verifying" {
				index = i
				break
			}
		}
		if index < 0 {
			s.state.ServiceRecoveryAttempts = oldA
			s.state.ServiceRecoveryBudgets = oldB
			return ServiceRecoveryAttempt{}, errors.New("recovery audit capacity reached")
		}
		s.state.ServiceRecoveryAttempts = append(s.state.ServiceRecoveryAttempts[:index:index], s.state.ServiceRecoveryAttempts[index+1:]...)
	}
	if err := s.save(); err != nil {
		s.state.ServiceRecoveryAttempts = oldA
		s.state.ServiceRecoveryBudgets = oldB
		return ServiceRecoveryAttempt{}, err
	}
	return a, nil
}

func (s *Store) AuthorizeServiceRecoveryExecution(id, binding string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for i, a := range s.state.ServiceRecoveryAttempts {
		if a.ID != id {
			continue
		}
		v := s.recoveryViewLocked(a.ProfileID, now)
		if v.Profile.Goal != nil && (v.Plan == nil || v.Grant.PlanID != a.PlanID) {
			return errors.New("approved goal plan expired or changed")
		}
		if a.State != "reserved" || v.Budget.InFlightID != id || !grantMatches(v, now) || v.Grant.ID != a.GrantID || v.Grant.CredentialBinding != binding || !v.DependenciesReady || v.Profile.Mode != "autonomous" || !v.Profile.Recovery.Enabled || v.Profile.Version != a.ProfileVersion || !FreshServiceObservation(v.Observation, now) || v.Observation.ID != a.BeforeID || RecoveryFailureAction(v.Observation) != a.Action || !slices.Contains(v.Profile.Recovery.AllowedActions, a.Action) {
			return errors.New("recovery authorization or preflight changed")
		}
		old := a
		a.State = "executing"
		s.state.ServiceRecoveryAttempts[i] = a
		if err := s.save(); err != nil {
			s.state.ServiceRecoveryAttempts[i] = old
			return err
		}
		return nil
	}
	return errors.New("recovery attempt not found")
}
func (s *Store) MarkServiceRecoveryVerifying(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.state.ServiceRecoveryAttempts {
		if a.ID == id {
			if a.State != "executing" {
				return errors.New("attempt is not executing")
			}
			old := a
			a.State = "verifying"
			a.CommandSucceeded = true
			s.state.ServiceRecoveryAttempts[i] = a
			if err := s.save(); err != nil {
				s.state.ServiceRecoveryAttempts[i] = old
				return err
			}
			return nil
		}
	}
	return errors.New("recovery attempt not found")
}
func (s *Store) FinishServiceRecovery(id, state, reason string, verificationIDs []string) (ServiceRecoveryAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if state != "verified" && state != "failed" && state != "interrupted" {
		return ServiceRecoveryAttempt{}, errors.New("invalid recovery outcome")
	}
	for i, a := range s.state.ServiceRecoveryAttempts {
		if a.ID != id {
			continue
		}
		if a.State != "reserved" && a.State != "executing" && a.State != "verifying" {
			return cloneRecoveryAttempt(a), nil
		}
		if state == "verified" {
			v := s.recoveryViewLocked(a.ProfileID, now)
			valid := a.State == "verifying" && a.CommandSucceeded && len(verificationIDs) == 2 && verificationIDs[0] != verificationIDs[1] && v.Profile.Version == a.ProfileVersion && v.Profile.Mode == "autonomous" && v.Profile.Recovery.Enabled && grantMatches(v, now) && v.Grant.ID == a.GrantID && v.DependenciesReady && v.Observation.ID == verificationIDs[1]
			var previous time.Time
			var mountInstance string
			for _, id := range verificationIDs {
				found := false
				for _, o := range s.state.ServiceObservations {
					if o.ID == id {
						found = o.ProfileID == a.ProfileID && o.ProfileVersion == a.ProfileVersion && o.Address == a.Address && o.RecoveryIdentity() == a.InstanceID && o.UID != nil && *o.UID == a.UID && o.RuntimeVerified && o.Purpose == "verification" && o.State == "normal" && o.FunctionalState == "passed" && o.Error == "" && FreshServiceObservation(o, now) && !o.At.Before(a.At) && o.At.After(previous)
						if a.Resource.Kind == "nfs-mount" {
							found = found && o.InstanceID != "" && o.ConfigurationState == "valid" && (mountInstance == "" || mountInstance == o.InstanceID)
							mountInstance = o.InstanceID
						}
						if a.Resource.Kind == "rabbitmq-stream" {
							found = found && HealthyRabbitMQObservation(v.Profile, o)
						}
						found = found && ServiceGoalSatisfied(v.Profile, o)
						previous = o.At
						break
					}
				}
				valid = valid && found
			}
			if !valid {
				return ServiceRecoveryAttempt{}, errors.New("two fresh successful verifications and current authorization required")
			}
		}
		oldA, oldB, oldG := s.state.ServiceRecoveryAttempts[i], s.state.ServiceRecoveryBudgets, s.state.ServiceRecoveryGrants
		a.State, a.Reason, a.CompletedAt = state, reason, now
		a.VerificationIDs = append([]string(nil), verificationIDs...)
		s.state.ServiceRecoveryAttempts[i] = a
		b := s.state.ServiceRecoveryBudgets[a.ResourceKey]
		if b.InFlightID == id {
			b.InFlightID = ""
			b.LastAttemptAt = now
		}
		s.state.ServiceRecoveryBudgets = copyRecoveryBudgets(oldB)
		s.state.ServiceRecoveryBudgets[a.ResourceKey] = b
		if a.Resource.Kind == "rabbitmq-stream" && state != "verified" {
			s.revokeUncertainRabbitMQGrants(a, now)
		}
		if err := s.save(); err != nil {
			s.state.ServiceRecoveryAttempts[i] = oldA
			s.state.ServiceRecoveryBudgets = oldB
			s.state.ServiceRecoveryGrants = oldG
			return ServiceRecoveryAttempt{}, err
		}
		return cloneRecoveryAttempt(a), nil
	}
	return ServiceRecoveryAttempt{}, errors.New("recovery attempt not found")
}
func (s *Store) interruptServiceRecoveries() error {
	changed := false
	now := time.Now().UTC()
	for i, a := range s.state.ServiceRecoveryAttempts {
		if a.State == "reserved" || a.State == "executing" || a.State == "verifying" {
			a.State = "interrupted"
			a.Reason = "controller restarted; command outcome requires observation"
			a.CompletedAt = now
			s.state.ServiceRecoveryAttempts[i] = a
			if a.Resource.Kind == "rabbitmq-stream" {
				s.revokeUncertainRabbitMQGrants(a, now)
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	for key, b := range s.state.ServiceRecoveryBudgets {
		if b.InFlightID != "" {
			b.InFlightID = ""
			b.LastAttemptAt = now
			b.Failures = 0
			s.state.ServiceRecoveryBudgets[key] = b
		}
	}
	return s.save()
}

// Caller holds the store lock. A failed/uncertain topology change requires a
// fresh human review, including approvals issued while that action was active.
func (s *Store) revokeUncertainRabbitMQGrants(a ServiceRecoveryAttempt, now time.Time) {
	s.state.ServiceRecoveryGrants = append([]ServiceRecoveryGrant(nil), s.state.ServiceRecoveryGrants...)
	for i, g := range s.state.ServiceRecoveryGrants {
		if g.ResourceKey == a.ResourceKey && g.InstanceID == a.InstanceID && g.RevokedAt.IsZero() {
			g.RevokedAt = now
			g.RevokedBy = "RabbitMQ outcome requires new human review"
			s.state.ServiceRecoveryGrants[i] = g
		}
	}
}
