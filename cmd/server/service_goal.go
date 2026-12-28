package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func registerServiceGoalPlans(mux *http.ServeMux, runtime *serviceRecoveryRuntime, queue *analysis.Queue, llm *llmSettings) {
	store := runtime.observer.store
	mux.HandleFunc("GET /api/service-profiles/{id}/goal-plans", func(w http.ResponseWriter, r *http.Request) {
		p, ok := store.ServiceProfile(r.PathValue("id"))
		if !ok {
			http.Error(w, "profile not found", 404)
			return
		}
		jobs := []core.AnalysisJob{}
		for _, j := range store.AnalysisJobs(500) {
			if j.Kind == "service-goal" && j.Key == "service-goal:"+p.ID {
				jobs = append(jobs, j)
				if len(jobs) == 20 {
					break
				}
			}
		}
		explanations := map[string]any{}
		observed := map[string]core.ServiceObservation{}
		for _, o := range store.ServiceObservations(p.ID, 100) {
			observed[o.ID] = o
		}
		for _, j := range jobs {
			if j.Plan == nil {
				continue
			}
			o, exists := observed[j.Plan.ObservationID]
			if !exists || o.ProfileVersion != p.Version || j.Plan.ProfileVersion != p.Version || o.Resource != p.Resource {
				continue
			}
			reason, available := core.GoalReasonOptions(p, o)[j.Plan.Decision]
			if !available {
				continue
			}
			explanations[j.ID] = map[string]any{"contract": core.GoalReasonContract, "observation_id": o.ID, "observed_at": o.CompletedAt, "reason": reason, "model_reason_matches": j.Plan.Reason == reason, "snapshot_only": true}
		}
		reviewable := ""
		for _, j := range jobs {
			if _, err := store.ReviewServiceGoalPlan(p.ID, j.ID); err == nil {
				reviewable = j.ID
				break
			}
		}
		respond(w, 200, map[string]any{"reviewable_plan_id": reviewable, "plans": jobs, "explanations": explanations, "queue": queue.Status(), "advisory_only": true, "automatic_execution": false})
	})
	mux.HandleFunc("POST /api/service-profiles/{id}/goal-plans", func(w http.ResponseWriter, r *http.Request) {
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		if actor.Role != "admin" && actor.Role != "operator" {
			http.Error(w, "administrator or operator required", 403)
			return
		}
		var input struct {
			ProfileVersion string `json:"profile_version"`
			ObservationID  string `json:"observation_id"`
		}
		if !decode(w, r, &input) {
			return
		}
		v := store.ServiceRecoveryView(r.PathValue("id"))
		p, o := v.Profile, v.Observation
		if p.ID == "" {
			http.Error(w, "profile not found", 404)
			return
		}
		if p.Goal == nil {
			http.Error(w, "goal profile required", 400)
			return
		}
		if input.ProfileVersion == "" || input.ObservationID == "" {
			http.Error(w, "reviewed profile_version and observation_id required", 400)
			return
		}
		if input.ProfileVersion != p.Version || input.ObservationID != o.ID || !core.FreshServiceObservation(o, time.Now().UTC()) {
			http.Error(w, "current profile and fresh evidence required", 409)
			return
		}
		config := llm.get()
		if !investigator.LocalGoalEndpoint(config.URL) || config.Model == "" {
			http.Error(w, "configure a loopback local model endpoint first", 409)
			return
		}
		version := discussionVersion(config)
		job, err := queue.Submit(analysis.Task{Job: core.AnalysisJob{Kind: "service-goal", ServiceProfileID: p.ID, ServiceProfileVersion: p.Version, ServiceObservationID: o.ID, Key: "service-goal:" + p.ID, InputVersion: discussionVersion(p.Version, o.ID, version), ConfigVersion: version, Model: config.Model}, Timeout: 25 * time.Second,
			Current: func() bool {
				current := store.ServiceRecoveryView(p.ID)
				return current.Profile.Version == p.Version && current.Observation.ID == o.ID && discussionVersion(llm.get()) == version
			},
			Run: func(ctx context.Context) (core.AnalysisResult, error) {
				plan, err := (investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key(), Admit: llm.interactiveGate("proposer")}).PlanServiceGoal(ctx, p, o)
				if err != nil {
					return core.AnalysisResult{}, err
				}
				return core.AnalysisResult{Plan: &plan}, nil
			}})
		if err != nil {
			if errors.Is(err, analysis.ErrFull) {
				w.Header().Set("Retry-After", "5")
				http.Error(w, err.Error(), 429)
			} else {
				http.Error(w, "planning queue unavailable", 503)
			}
			return
		}
		respond(w, 202, map[string]any{"job": job, "executed": false})
	})
}
