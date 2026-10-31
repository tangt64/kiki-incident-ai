package main

import (
	"errors"
	"io"
	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func registerServiceProfiles(mux *http.ServeMux, store *core.Store, queue *analysis.Queue, observers ...*serviceObserver) {
	var observer *serviceObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	mux.HandleFunc("GET /api/service-profiles", func(w http.ResponseWriter, r *http.Request) {
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		permissions := map[string]bool{"manage_profiles": actor.Role == "admin", "inspect": actor.Role == "admin" || actor.Role == "operator", "manage_recovery": actor.Role == "admin"}
		recoveryEnabled := observer != nil && observer.recovery != nil && observer.recovery.provider.enabled
		respond(w, 200, map[string]any{"profiles": store.ServiceProfiles(), "latest_observations": store.LatestServiceObservations(""), "capabilities": map[string]any{"schema_version": 8, "dry_run": observer != nil && observer.recovery != nil && permissions["inspect"], "manage_profiles": permissions["manage_profiles"], "inspect": permissions["inspect"], "manage_recovery": permissions["manage_recovery"], "configuration_only": observer == nil, "observation_enabled": observer != nil, "recovery_enabled": recoveryEnabled, "supported_observers": []string{"podman-container", "nfs-mount", "nfs-export", "rabbitmq-stream"}, "supported_configuration_validators": []string{"nfs-mount", "nfs-export", "rabbitmq-stream"}, "supported_recovery_providers": []string{"podman-container/direct", "nfs-mount/direct:mount", "rabbitmq-stream/direct:add_replica"}}})
	})
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		actor, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || actor.Role != "admin" {
			http.Error(w, "administrator required", http.StatusForbidden)
			return false
		}
		return true
	}
	mux.HandleFunc("PUT /api/service-profiles/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var in core.ServiceProfile
		if !decode(w, r, &in) {
			return
		}
		if in.ID != "" && in.ID != r.PathValue("id") {
			http.Error(w, "profile ID mismatch", 400)
			return
		}
		in.ID = r.PathValue("id")
		var conditions []core.ServiceProfileCondition
		match, create := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
		if create != "" && (create != "*" || match != "") {
			http.Error(w, "unsupported profile update precondition", 400)
			return
		}
		if create == "*" {
			conditions = append(conditions, core.ServiceProfileCondition{CreateOnly: true})
		} else if match != "" {
			conditions = append(conditions, core.ServiceProfileCondition{ExpectedVersion: strings.Trim(match, "\"")})
		}
		v, err := store.SaveServiceProfile(in, conditions...)
		if errors.Is(err, core.ErrServiceProfileConflict) {
			http.Error(w, err.Error(), http.StatusPreconditionFailed)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("DELETE /api/service-profiles/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var versions []string
		if match := r.Header.Get("If-Match"); match != "" {
			versions = append(versions, strings.Trim(match, "\""))
		}
		if err := store.DeleteServiceProfile(r.PathValue("id"), versions...); err != nil {
			if errors.Is(err, core.ErrServiceProfileConflict) {
				http.Error(w, err.Error(), http.StatusPreconditionFailed)
				return
			}
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 200, map[string]string{"status": "deleted"})
	})
	mux.HandleFunc("GET /api/service-profiles/{id}/observations", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := store.ServiceProfile(r.PathValue("id")); !ok {
			http.Error(w, "service profile not found", 404)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		respond(w, 200, map[string]any{"observations": store.ServiceObservations(r.PathValue("id"), limit)})
	})
	mux.HandleFunc("POST /api/service-profiles/{id}/inspect", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || actor.Role != "admin" && actor.Role != "operator" {
			http.Error(w, "administrator or operator required", 403)
			return
		}
		if observer == nil {
			http.Error(w, "service observer unavailable", 503)
			return
		}
		if _, ok := store.ServiceProfile(r.PathValue("id")); !ok {
			http.Error(w, "service profile not found", 404)
			return
		}
		if !consumeServiceInspectionBody(w, r) {
			return
		}
		v, err := observer.inspectInteractive(r.Context(), r.PathValue("id"))
		if err != nil {
			serviceObservationHTTPError(w, err)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("GET /api/service-observer", func(w http.ResponseWriter, r *http.Request) {
		if observer == nil {
			respond(w, 200, map[string]any{"enabled": false})
			return
		}
		respond(w, 200, observer.status())
	})
	mux.HandleFunc("GET /api/service-profiles/{id}/configuration", func(w http.ResponseWriter, r *http.Request) {
		p, ok := store.ServiceProfile(r.PathValue("id"))
		if !ok {
			http.Error(w, "profile not found", 404)
			return
		}
		for _, v := range store.LatestServiceObservations(p.Resource.Host) {
			if v.ProfileID == p.ID {
				findings := []core.ServiceFinding{}
				for _, f := range v.Findings {
					if f.Area == "configuration" {
						findings = append(findings, f)
					}
				}
				state := v.ConfigurationState
				if v.Stale {
					state = "unknown"
				}
				if state == "" {
					state = "unknown"
				}
				respond(w, 200, map[string]any{"state": state, "findings": findings, "observation_id": v.ID, "completed_at": v.CompletedAt, "stale": v.Stale})
				return
			}
		}
		respond(w, 200, map[string]any{"state": "unknown", "findings": []core.ServiceFinding{}, "reason": "no current configuration observation"})
	})
	mux.HandleFunc("GET /api/analysis-jobs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		respond(w, 200, map[string]any{"jobs": store.AnalysisJobs(limit), "queue": queue.Status()})
	})
}

// The UI sends POST {} even though inspection has no input fields. Read to EOF
// before admission so net/http can detect a disconnected client and cancel its
// request context. Bound both bytes and read time before reserving any slot.
func consumeServiceInspectionBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(5 * time.Second)); err == nil {
		defer controller.SetReadDeadline(time.Time{})
	}
	_, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4096))
	if err == nil {
		return true
	}
	code := http.StatusBadRequest
	var tooLarge *http.MaxBytesError
	var networkError net.Error
	if errors.As(err, &tooLarge) {
		code = http.StatusRequestEntityTooLarge
	} else if errors.As(err, &networkError) && networkError.Timeout() {
		code = http.StatusRequestTimeout
	}
	// A partial body cannot be reused; do not let net/http drain it again
	// after the scoped read deadline is reset.
	w.Header().Set("Connection", "close")
	http.Error(w, "inspection request body could not be read", code)
	return false
}
