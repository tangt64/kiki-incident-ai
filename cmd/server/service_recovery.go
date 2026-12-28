package main

import (
	"net/http"
	"strconv"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

type serviceRecoveryRuntime struct {
	noticeGate     func(string, string) bool
	observer       *serviceObserver
	provider       *podmanRecoveryProvider
	preflightSlots chan struct{}
	engine         *service.RecoveryEngine
}

func newServiceRecovery(observer *serviceObserver, automation *automationSettings, enabled bool) *serviceRecoveryRuntime {
	p := &podmanRecoveryProvider{observer: observer, automation: automation, enabled: enabled}
	return &serviceRecoveryRuntime{observer: observer, provider: p, preflightSlots: make(chan struct{}, 2), engine: &service.RecoveryEngine{Store: observer.store, Providers: map[string]service.RecoveryProvider{"rabbitmq-stream": &rabbitMQRecoveryProvider{base: p}, "podman-container": p, "nfs-mount": &nfsMountRecoveryProvider{base: p}}}}
}
func serviceRecoveryActor(r *http.Request) string {
	a, _ := r.Context().Value(principalKey{}).(issuedToken)
	if a.ID == "" {
		return "administrator"
	}
	return a.Label + " (" + a.ID + ")"
}
func registerServiceRecovery(mux *http.ServeMux, runtime *serviceRecoveryRuntime) {
	registerServicePreflight(mux, runtime)
	store := runtime.observer.store
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		a, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || a.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/service-recovery", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, map[string]any{"execution_enabled": runtime.provider.enabled, "scheduler": runtime.engine.Status(), "attempts": store.ServiceRecoveryAttempts("", 20)})
	})
	mux.HandleFunc("GET /api/service-profiles/{id}/recovery", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("view") == "monitor" {
			w.Header().Set("Cache-Control", "no-store")
			data, ok := store.MonitorJSON(r.PathValue("id"))
			if !ok {
				http.Error(w, "profile not found", 404)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(data))
			return
		}
		v := store.ServiceRecoveryView(r.PathValue("id"))
		if v.Profile.ID == "" {
			http.Error(w, "profile not found", 404)
			return
		}
		action, err := core.EvaluateServiceRecovery(v, time.Now().UTC())
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		v.Grant.CredentialBinding = ""
		// Resolve saved credentials locally for human review; never perform SSH here
		// or return secret material, command arguments or credential fingerprints.
		target := map[string]string{}
		address, credential, targetErr := runtime.observer.target(v.Profile)
		if targetErr == nil {
			target["address"], target["user"] = address, credential.User
		} else {
			target["error"] = "registered target or SSH credential unavailable"
		}
		respond(w, 200, map[string]any{"view": v, "target": target, "admission": map[string]any{"policy": "resource-round-robin", "resource_key": v.Profile.Resource.Key(), "waiting_limit": store.ServiceResourceWaitingLimit(v.Profile.Resource.Key())}, "policy_eligible": err == nil, "action": action, "reason": reason, "execution_enabled": runtime.provider.enabled, "attempts": store.ServiceRecoveryAttempts(v.Profile.ID, 100), "approvals": store.ServiceRecoveryApprovals(v.Profile.ID, 100)})
	})
	mux.HandleFunc("POST /api/service-profiles/{id}/recovery/approve", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input struct {
			PlanID         string `json:"plan_id,omitempty"`
			TTLSeconds     int    `json:"ttl_seconds"`
			ProfileVersion string `json:"profile_version"`
			ObservationID  string `json:"observation_id"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.ProfileVersion == "" || input.ObservationID == "" {
			http.Error(w, "reviewed profile_version and observation_id required", 400)
			return
		}
		if input.TTLSeconds == 0 {
			input.TTLSeconds = 3600
		}
		if input.TTLSeconds < 120 || input.TTLSeconds > 86400 {
			http.Error(w, "approval lifetime must be 120..86400 seconds", 400)
			return
		}
		v := store.ServiceRecoveryView(r.PathValue("id"))
		if v.Profile.ID == "" {
			http.Error(w, "profile not found", 404)
			return
		}
		if v.Profile.Version != input.ProfileVersion || v.Observation.ID != input.ObservationID {
			http.Error(w, "reviewed profile or observation changed", 409)
			return
		}
		if runtime.noticeGate != nil && !runtime.noticeGate(v.Profile.ID, v.Observation.ID) {
			http.Error(w, "administrator notice must be accepted and current before approval", 409)
			return
		}
		address, credential, err := runtime.observer.target(v.Profile)
		if err != nil || address != v.Observation.Address || v.Observation.UID == nil {
			http.Error(w, "current verified target and SSH identity required", 409)
			return
		}
		grant, err := store.GrantServiceRecovery(core.ServiceRecoveryGrant{PlanID: input.PlanID, ProfileID: v.Profile.ID, ProfileVersion: v.Profile.Version, ObservationID: v.Observation.ID, ResourceKey: v.Profile.Resource.Key(), Address: address, InstanceID: v.Observation.RecoveryIdentity(), UID: *v.Observation.UID, ConnectionUser: credential.User, CredentialBinding: credentialBinding(credential), ApprovedBy: serviceRecoveryActor(r), ExpiresAt: time.Now().Add(time.Duration(input.TTLSeconds) * time.Second)})
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		grant.CredentialBinding = ""
		respond(w, 200, grant)
	})
	mux.HandleFunc("POST /api/service-profiles/{id}/recovery/revoke", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if err := store.RevokeServiceRecovery(r.PathValue("id"), serviceRecoveryActor(r)); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 200, map[string]string{"status": "revoked"})
	})
	// Manual triggering obeys the exact same threshold, approval and retry budget.
	mux.HandleFunc("POST /api/service-profiles/{id}/recover", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var review service.RecoveryReview
		if r.Body != nil && r.ContentLength != 0 && !decode(w, r, &review) {
			return
		}
		var a core.ServiceRecoveryAttempt
		var err error
		if review.PlanID != "" || review.ProfileVersion != "" || review.ObservationID != "" || review.GrantID != "" {
			a, err = runtime.engine.RecoverReviewed(r.Context(), r.PathValue("id"), review)
		} else {
			// Preserve existing API and scheduled recovery clients without a UI review.
			a, err = runtime.engine.Recover(r.Context(), r.PathValue("id"))
		}
		if err != nil {
			respond(w, 409, map[string]any{"error": err.Error(), "attempt": a})
			return
		}
		respond(w, 200, a)
	})
	// Explicit history endpoint remains cache-only.
	mux.HandleFunc("GET /api/service-profiles/{id}/recoveries", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		respond(w, 200, map[string]any{"attempts": store.ServiceRecoveryAttempts(r.PathValue("id"), limit)})
	})
}
