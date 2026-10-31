package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestGoalReasonEightHistoricalRegressions(t *testing.T) {
	data, err := os.ReadFile("testdata/goal-reason-regressions.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name        string
			Profile     core.ServiceProfile
			Observation core.ServiceObservation
			Plan        core.GoalPlan
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 8 {
		t.Fatal("eight original cases required")
	}
	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := core.ValidateGoalPlan(c.Profile, c.Observation, c.Plan, c.Observation.CompletedAt)
			if err == nil || !strings.Contains(err.Error(), "reason must exactly match") {
				t.Fatal("old overclaim was not specifically rejected", err)
			}
			c.Plan.Reason = core.GoalReasonOptions(c.Profile, c.Observation)[c.Plan.Decision]
			if err := core.ValidateGoalPlan(c.Profile, c.Observation, c.Plan, c.Observation.CompletedAt); err != nil {
				t.Fatal(err)
			}
			if c.Observation.FunctionalState == "skipped" && !strings.Contains(c.Plan.Reason, "생략(통과 미확인)") {
				t.Fatal(c.Plan.Reason)
			}
			if c.Plan.Action == "mount" && (strings.Contains(c.Plan.Reason, "재시작") || !strings.Contains(c.Plan.Reason, "마운트(mount)")) {
				t.Fatal(c.Plan.Reason)
			}
			if c.Plan.Decision == "satisfied" && !strings.Contains(c.Plan.Reason, "복구 완료 이력을 뜻하지 않습니다") {
				t.Fatal(c.Plan.Reason)
			}
			c.Plan.Reason += " 복구가 완료되었습니다."
			if core.ValidateGoalReason(c.Profile, c.Observation, c.Plan) == nil {
				t.Fatal("appended invented fact accepted")
			}
		})
	}
}

func TestGoalHistoryPresentsEvidenceWithoutPromotingLegacyReason(t *testing.T) {
	o, _ := newPodmanTestObserver(t)
	p, obs := goalModelVector(t, goalModelCase{kind: "podman-container", name: "rootless-start"}, o)
	plan := core.GoalPlan{GoalID: p.Goal.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: obs.ID, Decision: "propose", Action: "start", EvidenceIDs: []string{obs.ID}, Reason: "기능 검증이 완료되고 복구되었습니다."}
	j, err := o.store.QueueAnalysis(core.AnalysisJob{Kind: "service-goal", Key: "service-goal:" + p.ID, ServiceProfileID: p.ID, ServiceProfileVersion: p.Version, ServiceObservationID: obs.ID, InputVersion: obs.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err = o.store.FinishAnalysis(j.ID, "succeeded", core.AnalysisResult{Plan: &plan}, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err = o.store.ReviewServiceGoalPlan(p.ID, j.ID); err == nil {
		t.Fatal("legacy explanation was reviewable")
	}
	runtime := newServiceRecovery(o, nil, false)
	mux := http.NewServeMux()
	registerServiceGoalPlans(mux, runtime, testAnalysisQueue(t, o.store), nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/service-profiles/"+p.ID+"/goal-plans", nil))
	var body struct {
		Reviewable   string `json:"reviewable_plan_id"`
		Explanations map[string]struct {
			Reason        string
			Matches       bool   `json:"model_reason_matches"`
			ObservationID string `json:"observation_id"`
		} `json:"explanations"`
		Plans []core.AnalysisJob
	}
	if err = json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		t.Fatal(w.Body.String(), err)
	}
	e := body.Explanations[j.ID]
	if body.Reviewable != "" || e.Matches || e.ObservationID != obs.ID || !strings.Contains(e.Reason, "생략(통과 미확인)") || len(body.Plans) != 1 || body.Plans[0].Plan.Reason != plan.Reason {
		t.Fatal(w.Body.String())
	}
	// Editing a profile cannot relabel an old explanation as current evidence.
	p.Name = "changed"
	if _, err = o.store.SaveServiceProfile(p); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/service-profiles/"+p.ID+"/goal-plans", nil))
	body.Explanations = nil
	if err = json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Explanations) != 0 {
		t.Fatal(w.Body.String(), err)
	}
	if len(o.store.ServiceRecoveryAttempts(p.ID, 100)) != 0 {
		t.Fatal("history read executed recovery")
	}
}
