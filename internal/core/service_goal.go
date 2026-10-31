package core

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Goals restrict existing providers. They never introduce commands or authority.
type ServiceGoal struct {
	ID                string   `json:"id"`
	Objective         string   `json:"objective"`
	SuccessConditions []string `json:"success_conditions"`
	AllowedActions    []string `json:"allowed_actions"`
	MaxPlanAgeSeconds int      `json:"max_plan_age_seconds"`
}

func (p *ServiceProfile) validateGoal() error {
	g := p.Goal
	if g == nil {
		return nil
	}
	if p.Mode != "autonomous" || !profileID.MatchString(g.ID) || strings.TrimSpace(g.Objective) == "" || len([]rune(g.Objective)) > 500 {
		return errors.New("goal requires an autonomous profile, ID and objective of 1..500 characters")
	}
	if g.MaxPlanAgeSeconds == 0 {
		g.MaxPlanAgeSeconds = 120
	}
	if g.MaxPlanAgeSeconds < 30 || g.MaxPlanAgeSeconds > 180 || len(g.AllowedActions) == 0 || len(g.AllowedActions) > 2 {
		return errors.New("goal requires allowed actions and a 30..180 second plan lifetime")
	}
	seen := map[string]bool{}
	for _, a := range g.AllowedActions {
		if seen[a] || !slices.Contains(p.Recovery.AllowedActions, a) {
			return errors.New("goal actions must be a distinct subset of recovery actions")
		}
		seen[a] = true
	}
	seen = map[string]bool{}
	for _, c := range g.SuccessConditions {
		if seen[c] || !slices.Contains([]string{"runtime_normal", "functional_passed", "configuration_valid"}, c) {
			return errors.New("unsupported or duplicate goal success condition")
		}
		seen[c] = true
	}
	if !seen["runtime_normal"] || !seen["functional_passed"] || ((p.Resource.Kind == "nfs-mount" || p.Resource.Kind == "rabbitmq-stream") && !seen["configuration_valid"]) {
		return errors.New("goal requires runtime_normal and functional_passed; NFS/RabbitMQ also require configuration_valid")
	}
	return nil
}

func ServiceGoalSatisfied(p ServiceProfile, o ServiceObservation) bool {
	if o.State != "normal" || o.FunctionalState != "passed" || !o.RuntimeVerified || o.Error != "" {
		return false
	}
	return p.Goal == nil || !slices.Contains(p.Goal.SuccessConditions, "configuration_valid") || o.ConfigurationState == "valid"
}

// GoalPlan is the only model output schema. Binding metadata belongs to the job.
type GoalPlan struct {
	GoalID         string   `json:"goal_id"`
	ProfileID      string   `json:"profile_id"`
	ProfileVersion string   `json:"profile_version"`
	ObservationID  string   `json:"observation_id"`
	Decision       string   `json:"decision"` // propose, hold, satisfied
	Action         string   `json:"action"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Reason         string   `json:"reason"`
}

// A model cannot reinterpret explicit configuration errors or an unverified
// execution identity as a recoverable failure, even when runtime flags agree.
func goalEvidenceReady(p ServiceProfile, o ServiceObservation) bool {
	if !o.RuntimeVerified || o.UID == nil || o.RecoveryIdentity() == "" || o.Error != "" || o.ConfigurationState == "invalid" || o.ConfigurationState == "drift" {
		return false
	}
	if p.Goal != nil && slices.Contains(p.Goal.SuccessConditions, "configuration_valid") && o.ConfigurationState != "valid" {
		return false
	}
	for _, finding := range o.Findings {
		if finding.Area == "configuration" && finding.State == "failed" {
			return false
		}
	}
	return p.Resource.Kind != "rabbitmq-stream" || ValidRabbitMQIdentity(p, o)
}

// GoalAssessment is an advisory summary of measured facts and profile limits,
// not execution eligibility or authorization. Small models need not rediscover
// provider identity rules or resolve conflicting action lists from prose.
type GoalAssessment struct {
	Satisfied       bool     `json:"satisfied"`
	CandidateAction string   `json:"candidate_action"`
	HoldReasons     []string `json:"hold_reasons"`
}

func AssessServiceGoal(p ServiceProfile, o ServiceObservation, now time.Time) GoalAssessment {
	a := GoalAssessment{HoldReasons: []string{}}
	if p.Goal == nil {
		a.HoldReasons = append(a.HoldReasons, "goal_missing")
		return a
	}
	if o.ProfileVersion != p.Version || o.Resource != p.Resource {
		a.HoldReasons = append(a.HoldReasons, "profile_or_resource_changed")
	}
	if !FreshServiceObservation(o, now) {
		a.HoldReasons = append(a.HoldReasons, "fresh_observation_required")
	}
	if !o.RuntimeVerified || o.UID == nil || o.RecoveryIdentity() == "" {
		a.HoldReasons = append(a.HoldReasons, "verified_execution_identity_required")
	}
	if o.Error != "" {
		a.HoldReasons = append(a.HoldReasons, "observation_error")
	}
	if o.ConfigurationState == "invalid" || o.ConfigurationState == "drift" {
		a.HoldReasons = append(a.HoldReasons, "configuration_error")
	}
	if slices.Contains(p.Goal.SuccessConditions, "configuration_valid") && o.ConfigurationState != "valid" {
		a.HoldReasons = append(a.HoldReasons, "valid_configuration_evidence_required")
	}
	for _, f := range o.Findings {
		if f.Area == "configuration" && f.State == "failed" {
			a.HoldReasons = append(a.HoldReasons, "configuration_finding_failed")
			break
		}
	}
	if p.Resource.Kind == "rabbitmq-stream" && !ValidRabbitMQIdentity(p, o) {
		a.HoldReasons = append(a.HoldReasons, "broker_identity_mismatch")
	}
	if len(a.HoldReasons) > 0 {
		return a
	}
	if ServiceGoalSatisfied(p, o) && (p.Resource.Kind != "rabbitmq-stream" || HealthyRabbitMQObservation(p, o)) {
		a.Satisfied = true
		return a
	}
	action := RecoveryFailureAction(o)
	if action == "" {
		a.HoldReasons = append(a.HoldReasons, "no_supported_failure_action")
	} else if !slices.Contains(p.Recovery.AllowedActions, action) || !slices.Contains(p.Goal.AllowedActions, action) {
		a.HoldReasons = append(a.HoldReasons, "action_not_allowed_by_profile")
	} else {
		a.CandidateAction = action
	}
	return a
}

func ValidateGoalPlan(p ServiceProfile, o ServiceObservation, plan GoalPlan, now time.Time) error {
	if p.Goal == nil || plan.GoalID != p.Goal.ID || plan.ProfileID != p.ID || plan.ProfileVersion != p.Version || plan.ObservationID != o.ID || o.ProfileVersion != p.Version || o.Resource != p.Resource || !FreshServiceObservation(o, now) {
		return errors.New("plan requires the current goal, profile and fresh observation")
	}
	if len(plan.EvidenceIDs) != 1 || plan.EvidenceIDs[0] != o.ID || strings.TrimSpace(plan.Reason) == "" || len([]rune(plan.Reason)) > 1000 {
		return errors.New("plan requires the supplied observation evidence and a bounded reason")
	}
	switch plan.Decision {
	case "propose":
		if !goalEvidenceReady(p, o) {
			return errors.New("proposal requires verified execution identity and no configuration errors")
		}
		if ServiceGoalSatisfied(p, o) || plan.Action == "" || plan.Action != RecoveryFailureAction(o) || !slices.Contains(p.Goal.AllowedActions, plan.Action) || !slices.Contains(p.Recovery.AllowedActions, plan.Action) {
			return errors.New("proposed action is not supported by observed failure and goal policy")
		}
	case "hold":
		if plan.Action != "" {
			return errors.New("hold cannot contain an action")
		}
	case "satisfied":
		if plan.Action != "" || !goalEvidenceReady(p, o) || !ServiceGoalSatisfied(p, o) || p.Resource.Kind == "rabbitmq-stream" && !HealthyRabbitMQObservation(p, o) {
			return errors.New("goal success requires measured success conditions")
		}
	default:
		return errors.New("unsupported plan decision")
	}
	return ValidateGoalReason(p, o, plan)
}

// Called under the store lock. Approval requires exact evidence; execution may
// collect newer live probes, but must retain the same identity and failure action.
func (s *Store) goalPlanLocked(v ServiceRecoveryView, id string, exact bool, now time.Time) (*AnalysisJob, error) {
	for i := len(s.state.AnalysisJobs) - 1; i >= 0; i-- {
		j := s.state.AnalysisJobs[i]
		if j.Kind == "service-goal" && j.Key == "service-goal:"+v.Profile.ID && j.ID != id {
			return nil, errors.New("goal plan superseded by a newer request")
		}
		if j.ID != id {
			continue
		}
		if j.Kind != "service-goal" || j.State != "succeeded" || j.Plan == nil || j.Plan.Decision != "propose" || j.Plan.ProfileID != v.Profile.ID || v.Profile.Goal == nil {
			break
		}
		var source ServiceObservation
		for _, o := range s.state.ServiceObservations {
			if o.ID == j.Plan.ObservationID {
				source = o
				break
			}
		}
		if ValidateGoalPlan(v.Profile, source, *j.Plan, now) != nil || now.Sub(j.QueuedAt) > time.Duration(v.Profile.Goal.MaxPlanAgeSeconds)*time.Second || now.Sub(source.At) > time.Duration(v.Profile.Goal.MaxPlanAgeSeconds)*time.Second {
			break
		}
		o := v.Observation
		if (exact && source.ID != o.ID) || source.Address != o.Address || source.RecoveryIdentity() != o.RecoveryIdentity() || source.UID == nil || o.UID == nil || *source.UID != *o.UID || j.Plan.Action != RecoveryFailureAction(o) || !goalEvidenceReady(v.Profile, o) {
			break
		}
		for _, a := range s.state.ServiceRecoveryAttempts {
			if a.PlanID == j.ID && a.ID != v.Budget.InFlightID {
				return nil, errors.New("goal plan already attempted; request and review a new plan")
			}
		}
		copy := cloneAnalysis(j)
		return &copy, nil
	}
	return nil, errors.New("fresh reviewed goal plan with matching evidence, identity and action required")
}

func (s *Store) ReviewServiceGoalPlan(profileID, planID string) (AnalysisJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.goalPlanLocked(s.recoveryViewLocked(profileID, time.Now().UTC()), planID, true, time.Now().UTC())
	if err != nil {
		return AnalysisJob{}, err
	}
	return *j, nil
}
