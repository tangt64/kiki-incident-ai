package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"kiki-incident-ai/internal/adminmail"
	"kiki-incident-ai/internal/core"
)

// User suspended this unfinished feature. Configuration cannot override this lock.
const adminMailImplementationEnabled = false

type adminMailService struct {
	enabled    bool
	store      *core.Store
	outbox     *adminmail.Outbox
	sender     adminmail.Sender
	profileIDs map[string]bool
}

func (s *adminMailService) readyForApproval(profileID, observationID string) bool {
	return s.readyForApprovalAt(profileID, observationID, time.Now())
}
func (s *adminMailService) readyForApprovalAt(profileID, observationID string, now time.Time) bool {
	if !adminMailImplementationEnabled || !s.enabled || s.outbox == nil {
		return false
	}
	v := s.store.ServiceRecoveryView(profileID)
	if v.Observation.ID != observationID || !core.FreshServiceObservation(v.Observation, now) || v.Observation.RecoveryIdentity() == "" {
		return false
	}
	for _, n := range s.outbox.List() {
		if n.Event.ProfileID != profileID || n.Event.Kind != "service_observation" || n.MailStatus != "accepted" || n.ReviewStatus != "awaiting_approval" || now.Sub(n.CreatedAt) > 30*time.Minute || n.CreatedAt.After(now.Add(5*time.Second)) {
			continue
		}
		for _, o := range s.store.ServiceObservations(profileID, 100) {
			if o.ID == n.Event.ObservationID && o.ProfileVersion == v.Profile.Version && o.Resource == v.Profile.Resource && o.RecoveryIdentity() == v.Observation.RecoveryIdentity() {
				return true
			}
		}
	}
	return false
}

func openAdminMail(dataPath string, store *core.Store) (*adminMailService, error) {
	svc := &adminMailService{store: store, profileIDs: map[string]bool{}}
	if !adminMailImplementationEnabled {
		return svc, nil
	}
	flag := os.Getenv("INCIDENT_ADMIN_MAIL_ENABLED")
	if flag != "" && flag != "false" && flag != "true" {
		return nil, errors.New("invalid administrator mail flag")
	}
	if flag != "true" {
		return svc, nil
	}
	relay := adminmail.Relay{URL: os.Getenv("INCIDENT_ADMIN_MAIL_RELAY_URL"), KeyFile: os.Getenv("INCIDENT_ADMIN_MAIL_RELAY_KEY_FILE")}
	if e := relay.CheckConfiguration(); e != nil {
		return nil, e
	}
	for _, id := range strings.Split(os.Getenv("INCIDENT_ADMIN_MAIL_PROFILE_IDS"), ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`).MatchString(id) {
			return nil, errors.New("invalid administrator mail profile ID")
		}
		svc.profileIDs[id] = true
	}
	path, e := filepath.Abs(dataPath + ".admin-mail.json")
	if e != nil {
		return nil, e
	}
	svc.outbox, e = adminmail.Open(path)
	if e != nil {
		return nil, e
	}
	svc.enabled = true
	svc.sender = relay
	return svc, nil
}

func (s *adminMailService) register(mux *http.ServeMux) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		actor, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || actor.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/admin-notices", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		items := []adminmail.Notice{}
		if s.outbox != nil {
			items = s.outbox.List()
		}
		respond(w, 200, map[string]any{"enabled": adminMailImplementationEnabled && s.enabled, "suspended": !adminMailImplementationEnabled, "recipient": "tang@dustbox.kr", "notices": items, "execution_allowed": false, "approval_scope": "notification_only; existing authenticated recovery approval remains separate", "delivery_confirmation": "SMTP acceptance is not inbox delivery"})
	})
	mux.HandleFunc("POST /api/admin-notices/test", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if !adminMailImplementationEnabled || !s.enabled {
			http.Error(w, "administrator mail is disabled", 503)
			return
		}
		var in struct {
			TestID string `json:"test_id"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&in) != nil || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`).MatchString(in.TestID) {
			http.Error(w, "bounded test_id required", 400)
			return
		}
		event := adminmail.Event{ID: adminmail.ID("integration_test", in.TestID), Kind: "integration_test", State: "awaiting_approval"}
		n, e := s.outbox.Enqueue(event)
		if e != nil {
			http.Error(w, "notice could not be saved", 503)
			return
		}
		if n.MailStatus == "queued" {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			n, e = s.outbox.Deliver(ctx, event.ID, s.sender)
		}
		code := 200
		if e != nil || n.MailStatus != "accepted" {
			code = 202
		}
		respond(w, code, map[string]any{"notice": n, "execution_allowed": false, "delivery_confirmed": false})
	})
}

// Only current, verified watch observations from an operator-scoped allowlist
// become notices. This passive collector has no recovery engine reference.
func (s *adminMailService) collect(ctx context.Context) {
	if !adminMailImplementationEnabled || !s.enabled {
		return
	}
	for id := range s.profileIDs {
		view := s.store.ServiceRecoveryView(id)
		p, o := view.Profile, view.Observation
		if p.ID == "" || !p.ObservationEnabled || !core.FreshServiceObservation(o, time.Now()) || !o.RuntimeVerified || o.Error != "" || o.ProfileVersion != p.Version || o.Resource != p.Resource || o.Purpose != "" && o.Purpose != "watch" {
			continue
		}
		abnormal := o.State == "unhealthy" || o.State == "stopped" || o.State == "missing"
		existing := false
		for _, n := range s.outbox.List() {
			if n.Event.ProfileID != id || n.ReviewStatus != "awaiting_approval" {
				continue
			}
			if !abnormal {
				_ = s.outbox.Retire(n.Event.ID)
			} else {
				existing = true
			}
		}
		if !abnormal || existing {
			continue
		}
		event := adminmail.Event{ID: adminmail.ID("watch", id, p.Version, o.ID), Kind: "service_observation", ProfileID: id, ObservationID: o.ID, State: "awaiting_approval"}
		n, e := s.outbox.Enqueue(event)
		if e != nil {
			continue
		}
		if n.MailStatus == "queued" {
			sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			_, _ = s.outbox.Deliver(sendCtx, event.ID, s.sender)
			cancel()
		}
	}
}
func (s *adminMailService) start(ctx context.Context) {
	if !adminMailImplementationEnabled || !s.enabled {
		return
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.collect(ctx)
			}
		}
	}()
}
