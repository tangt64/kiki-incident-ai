package core

import (
	"path/filepath"
	"testing"
	"time"
)

func goalStore(t *testing.T) (*Store, ServiceProfile, ServiceObservation, AnalysisJob) {
	t.Helper()
	s, p := recoveryStore(t)
	p.Goal = &ServiceGoal{ID: "restore-web", Objective: "Restore HTTP availability", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{"start"}}
	var err error
	p, err = s.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	failureSeries(t, s, p)
	o := s.ServiceRecoveryView(p.ID).Observation
	plan := GoalPlan{GoalID: p.Goal.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, Decision: "propose", Action: "start", EvidenceIDs: []string{o.ID}, Reason: "Observed exited container; HTTP unavailable"}
	plan.Reason = GoalReasonOptions(p, o)[plan.Decision]
	j, err := s.QueueAnalysis(AnalysisJob{Kind: "service-goal", ServiceProfileID: p.ID, ServiceProfileVersion: p.Version, ServiceObservationID: o.ID, Key: "service-goal:" + p.ID, InputVersion: o.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishAnalysis(j.ID, "succeeded", AnalysisResult{Plan: &plan}, "", true); err != nil {
		t.Fatal(err)
	}
	j, _ = s.LatestAnalysis(j.Key)
	return s, p, o, j
}

func TestGoalContractAndUntrustedProposal(t *testing.T) {
	_, p, o, j := goalStore(t)
	for _, change := range []string{"action", "evidence", "version", "target", "success", "hold-action", "reason", "decision"} {
		t.Run(change, func(t *testing.T) {
			plan := *j.Plan
			switch change {
			case "action":
				plan.Action = "restart"
			case "evidence":
				plan.EvidenceIDs = []string{"invented"}
			case "version":
				plan.ProfileVersion = "old"
			case "target":
				plan.ProfileID = "other"
			case "success":
				plan.Decision = "satisfied"
				plan.Action = ""
			case "hold-action":
				plan.Decision = "hold"
			case "reason":
				plan.Reason = ""
			case "decision":
				plan.Decision = "execute"
			}
			if ValidateGoalPlan(p, o, plan, time.Now()) == nil {
				t.Fatal("unsafe proposal accepted")
			}
		})
	}
	for _, change := range []string{"action", "condition", "missing", "ttl", "mode"} {
		t.Run("contract-"+change, func(t *testing.T) {
			v := cloneProfile(p)
			switch change {
			case "action":
				v.Goal.AllowedActions = []string{"mount"}
			case "condition":
				v.Goal.SuccessConditions = append(v.Goal.SuccessConditions, "llm_says_healthy")
			case "missing":
				v.Goal.SuccessConditions = nil
			case "ttl":
				v.Goal.MaxPlanAgeSeconds = 181
			case "mode":
				v.Mode = "observe"
				v.Recovery = RecoveryPolicy{}
			}
			if _, err := NormalizedServiceProfile(v); err == nil {
				t.Fatal("invalid goal contract accepted")
			}
		})
	}
}

func TestGoalApprovalBindsPlanAndExpiresWithoutBudgetUse(t *testing.T) {
	s, p, o, j := goalStore(t)
	g := ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, ResourceKey: p.Resource.Key(), Address: o.Address, InstanceID: o.RecoveryIdentity(), UID: *o.UID, ConnectionUser: "alice", CredentialBinding: "digest", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := s.GrantServiceRecovery(g); err == nil {
		t.Fatal("plan-less approval accepted")
	}
	g.PlanID = j.ID
	if _, err := s.GrantServiceRecovery(g); err != nil {
		t.Fatal(err)
	}
	v := s.ServiceRecoveryView(p.ID)
	if a, err := EvaluateServiceRecovery(v, time.Now()); err != nil || a != "start" {
		t.Fatal(a, err)
	}
	// A detached/live preflight can replace the latest observation without losing
	// the approved identity, but cannot be used to approve old evidence again.
	recoverySample(t, s, p, "stopped", "preflight", time.Now())
	if _, err := s.ReviewServiceGoalPlan(p.ID, j.ID); err == nil {
		t.Fatal("stale evidence was reviewable")
	}
	if _, err := EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	expired := s.recoveryViewLocked(p.ID, time.Now().Add(121*time.Second))
	s.mu.Unlock()
	if _, err := EvaluateServiceRecovery(expired, time.Now().Add(121*time.Second)); err == nil {
		t.Fatal("expired plan authorized")
	}
	if len(s.ServiceRecoveryAttempts(p.ID, 100)) != 0 {
		t.Fatal("planning consumed attempt budget")
	}
	// A successful persisted record is detached from callers.
	j.Plan.Action = "restart"
	actual, _ := s.LatestAnalysis(j.Key)
	if actual.Plan.Action != "start" {
		t.Fatal("plan alias mutated store")
	}
	recoverySample(t, s, p, "unhealthy", "watch", time.Now().Add(time.Millisecond))
	if _, err := EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil {
		t.Fatal("changed failure reused plan")
	}
}

func TestNewGoalRequestSupersedesPriorAdvice(t *testing.T) {
	s, p, o, j := goalStore(t)
	if _, err := s.ReviewServiceGoalPlan(p.ID, j.ID); err != nil {
		t.Fatal(err)
	}
	_, err := s.QueueAnalysis(AnalysisJob{Kind: "service-goal", Key: j.Key, ServiceProfileID: p.ID, ServiceProfileVersion: p.Version, ServiceObservationID: o.ID, InputVersion: "new-model-snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ReviewServiceGoalPlan(p.ID, j.ID); err == nil {
		t.Fatal("prior advice remained reviewable while a newer model request was pending")
	}
	s, err = Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecoverAnalysisJobs(); err != nil {
		t.Fatal(err)
	}
	latest, _ := s.LatestAnalysis(j.Key)
	if latest.State != "interrupted" {
		t.Fatal(latest)
	}
	if _, err = s.ReviewServiceGoalPlan(p.ID, j.ID); err == nil {
		t.Fatal("restart revived old advice")
	}
}

func TestGoalPlanBlocksExplicitConfigurationAndUnverifiedSuccess(t *testing.T) {
	_, p, o, j := goalStore(t)
	for _, change := range []string{"invalid", "drift", "finding"} {
		t.Run(change, func(t *testing.T) {
			v := cloneServiceObservation(o)
			if change == "finding" {
				v.Findings = []ServiceFinding{{Area: "configuration", State: "failed", Code: "config.invalid"}}
			} else {
				v.ConfigurationState = change
			}
			if ValidateGoalPlan(p, v, *j.Plan, time.Now()) == nil {
				t.Fatal("configuration error accepted a runtime start plan")
			}
		})
	}
	p.Goal.SuccessConditions = append(p.Goal.SuccessConditions, "configuration_valid")
	o.ConfigurationState = "unknown"
	if ValidateGoalPlan(p, o, *j.Plan, time.Now()) == nil || AssessServiceGoal(p, o, time.Now()).CandidateAction != "" {
		t.Fatal("required configuration evidence missing")
	}
	o.ConfigurationState = "valid"
	plan := *j.Plan
	plan.Decision = "satisfied"
	plan.Action = ""
	o.State = "normal"
	o.FunctionalState = "passed"
	o.UID = nil
	if ValidateGoalPlan(p, o, plan, time.Now()) == nil {
		t.Fatal("unverified identity accepted model success")
	}
}

func TestGoalAssessmentAndLiveConfigurationBlock(t *testing.T) {
	s, p, o, j := goalStore(t)
	a := AssessServiceGoal(p, o, time.Now())
	if a.Satisfied || a.CandidateAction != "start" || len(a.HoldReasons) != 0 {
		t.Fatal(a)
	}
	g := ServiceRecoveryGrant{PlanID: j.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, ResourceKey: p.Resource.Key(), Address: o.Address, InstanceID: o.RecoveryIdentity(), UID: *o.UID, ConnectionUser: "alice", CredentialBinding: "digest", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := s.GrantServiceRecovery(g); err != nil {
		t.Fatal(err)
	}
	view := s.ServiceRecoveryView(p.ID)
	// Detached dry-run evidence can differ without being saved. It must not
	// inherit eligibility from an earlier approved configuration.
	view.Observation.ConfigurationState = "invalid"
	if _, err := EvaluateServiceRecovery(view, time.Now()); err == nil {
		t.Fatal("live invalid configuration was eligible")
	}
	a = AssessServiceGoal(p, view.Observation, time.Now())
	if a.CandidateAction != "" || len(a.HoldReasons) == 0 {
		t.Fatal(a)
	}
	o.ConfigurationState = "invalid"
	o.Purpose = "preflight"
	o.At = time.Now()
	o.CompletedAt = o.At
	if _, err := s.SaveServiceObservation(o); err != nil {
		t.Fatal(err)
	}
	if _, err := EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil {
		t.Fatal("stored configuration drift reused approval")
	}
}

func TestGoalContractsUseNFSAndRabbitMQProviders(t *testing.T) {
	for _, kind := range []string{"nfs-mount", "rabbitmq-stream"} {
		t.Run(kind, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			s.RegisterNode("node", "192.0.2.10")
			p := nfsAutoProfile()
			action := "mount"
			if kind == "rabbitmq-stream" {
				p = rabbitProfile(t)
				action = "add_replica"
			}
			p.Goal = &ServiceGoal{ID: "restore", Objective: "Restore provider function", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{action}}
			if _, err = s.SaveServiceProfile(p); err == nil {
				t.Fatal("configuration success condition missing")
			}
			p.Goal.SuccessConditions = append(p.Goal.SuccessConditions, "configuration_valid")
			p, err = s.SaveServiceProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			var o ServiceObservation
			if kind == "nfs-mount" {
				for i := 0; i < 3; i++ {
					o = nfsRecoverySample(t, s, p, "missing", "watch", time.Now())
				}
			} else {
				uid := 0
				o = ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: time.Now(), CompletedAt: time.Now(), Purpose: "watch", State: "unhealthy", FunctionalState: "failed", ConfigurationState: "valid", RuntimeVerified: true, UID: &uid, RabbitMQ: &RabbitMQObservation{StreamID: "generation", TargetNode: p.RabbitMQ.TargetNode, RecoveryReady: true}}
				o.InstanceID = RabbitMQScopeID(p.RabbitMQ.ClusterName, p.Resource, "generation")
				o, err = s.SaveServiceObservation(o)
				if err != nil {
					t.Fatal(err)
				}
			}
			plan := GoalPlan{GoalID: p.Goal.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, Decision: "propose", Action: action, EvidenceIDs: []string{o.ID}, Reason: "Verified recoverable provider failure"}
			plan.Reason = GoalReasonOptions(p, o)[plan.Decision]
			if err = ValidateGoalPlan(p, o, plan, time.Now()); err != nil {
				t.Fatal(err)
			}
			j, err := s.QueueAnalysis(AnalysisJob{Kind: "service-goal", Key: "service-goal:" + p.ID, ServiceProfileID: p.ID, ServiceProfileVersion: p.Version, ServiceObservationID: o.ID, InputVersion: o.ID})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.FinishAnalysis(j.ID, "succeeded", AnalysisResult{Plan: &plan}, "", true); err != nil {
				t.Fatal(err)
			}
			_, err = s.GrantServiceRecovery(ServiceRecoveryGrant{PlanID: j.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, ResourceKey: p.Resource.Key(), Address: o.Address, InstanceID: o.RecoveryIdentity(), UID: *o.UID, ConnectionUser: "root", CredentialBinding: "digest", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err != nil || got != action {
				t.Fatal(got, err)
			}
			o.ID = ""
			o.At = time.Now()
			o.CompletedAt = o.At
			o.ConfigurationState = "invalid"
			if _, err = s.SaveServiceObservation(o); err != nil {
				t.Fatal(err)
			}
			if _, err = EvaluateServiceRecovery(s.ServiceRecoveryView(p.ID), time.Now()); err == nil {
				t.Fatal("configuration drift allowed goal action")
			}
		})
	}
}
