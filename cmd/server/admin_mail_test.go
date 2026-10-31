package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/adminmail"
	"kiki-incident-ai/internal/core"
)

type noticeTestSender struct{ calls atomic.Int32 }

func (s *noticeTestSender) Send(_ context.Context, e adminmail.Event) (adminmail.Receipt, error) {
	s.calls.Add(1)
	return adminmail.Receipt{EventID: e.ID, MailStatus: "accepted", AcceptedAt: time.Now().UTC().Format(time.RFC3339Nano)}, nil
}
func TestAdminMailAPIAuthorizationAndPending(t *testing.T) {
	if !adminMailImplementationEnabled {
		t.Skip("User suspended the unfinished mail feature; draft tests retained")
	}
	o, _ := newPodmanTestObserver(t)
	box, e := adminmail.Open(filepath.Join(t.TempDir(), "mail.json"))
	if e != nil {
		t.Fatal(e)
	}
	sender := &noticeTestSender{}
	svc := &adminMailService{enabled: true, store: o.store, outbox: box, sender: sender}
	mux := http.NewServeMux()
	svc.register(mux)
	tokens, _ := openTokenRegistry(filepath.Join(t.TempDir(), "tokens.json"))
	_, viewer, _ := tokens.createWithPolicy("viewer", "viewer", nil)
	_, operator, _ := tokens.createWithPolicy("operator", "operator", nil)
	handler := apiAccess("test-only-admin", tokens, mux)
	send := func(token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/admin-notices/test", strings.NewReader(body))
		if token != "" {
			r.Header.Set("X-Incident-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, token := range []string{"", viewer, operator} {
		if w := send(token, `{"test_id":"integration-1"}`); w.Code != 401 && w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if w := send("test-only-admin", `{"test_id":"integration-1","to":"other@example.com"}`); w.Code != 400 {
		t.Fatal("recipient override accepted", w.Code)
	}
	for i := 0; i < 3; i++ {
		w := send("test-only-admin", `{"test_id":"integration-1"}`)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var d struct {
			Notice adminmail.Notice `json:"notice"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &d)
		if d.Notice.MailStatus != "accepted" || d.Notice.ReviewStatus != "awaiting_approval" || d.Notice.ExecutionAllowed || d.Notice.DeliveryConfirmed {
			t.Fatal(d)
		}
	}
	if sender.calls.Load() != 1 || len(o.store.ServiceRecoveryAttempts("", 100)) != 0 {
		t.Fatal("duplicate or recovery side effect")
	}
	if g := o.store.ServiceRecoveryView("alice-web").Grant; g.ID != "" {
		t.Fatal("mail created grant")
	}
}
func TestAdminMailCollectOnlyCurrentScopedVerifiedObservations(t *testing.T) {
	if !adminMailImplementationEnabled {
		t.Skip("User suspended the unfinished mail feature; draft tests retained")
	}
	o, p := newPodmanTestObserver(t)
	p.ObservationEnabled = true
	p, e := o.store.SaveServiceProfile(p)
	if e != nil {
		t.Fatal(e)
	}
	box, _ := adminmail.Open(filepath.Join(t.TempDir(), "mail.json"))
	sender := &noticeTestSender{}
	svc := &adminMailService{enabled: true, store: o.store, outbox: box, sender: sender, profileIDs: map[string]bool{p.ID: true}}
	at := time.Now().UTC()
	uid := 1001
	sample := func(state string, verified bool, purpose string) {
		at = at.Add(time.Millisecond)
		_, err := o.store.SaveServiceObservation(core.ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: state, RuntimeState: "exited", FunctionalState: "skipped", RuntimeVerified: verified, UID: &uid, ContainerID: strings.Repeat("a", 64), Purpose: purpose})
		if err != nil {
			t.Fatal(err)
		}
	}
	sample("stopped", false, "watch")
	svc.collect(context.Background())
	if sender.calls.Load() != 0 {
		t.Fatal("unverified notice")
	}
	sample("stopped", true, "preflight")
	svc.collect(context.Background())
	if sender.calls.Load() != 0 {
		t.Fatal("preflight notice")
	}
	sample("stopped", true, "watch")
	svc.collect(context.Background())
	svc.collect(context.Background())
	if sender.calls.Load() != 1 {
		t.Fatal("missed or duplicate notice", sender.calls.Load())
	}
	sample("stopped", true, "watch")
	svc.collect(context.Background())
	if sender.calls.Load() != 1 {
		t.Fatal("same episode duplicated")
	}
	sample("normal", true, "watch")
	svc.collect(context.Background())
	if box.List()[0].ReviewStatus != "no_longer_current" {
		t.Fatal("healthy event not retired")
	}
	sample("stopped", true, "watch")
	svc.collect(context.Background())
	if sender.calls.Load() != 2 {
		t.Fatal("new episode missed")
	}
	if o.store.ServiceRecoveryView(p.ID).Grant.ID != "" || len(o.store.ServiceRecoveryAttempts("", 100)) != 0 {
		t.Fatal("notification changed recovery")
	}
}
func TestAdminMailDisabledMakesNoOutboxOrRemoteCall(t *testing.T) {
	t.Setenv("INCIDENT_ADMIN_MAIL_ENABLED", "false")
	o, _ := newPodmanTestObserver(t)
	svc, e := openAdminMail(filepath.Join(t.TempDir(), "state.json"), o.store)
	if e != nil || svc.enabled || svc.outbox != nil {
		t.Fatal(svc, e)
	}
	mux := http.NewServeMux()
	svc.register(mux)
	handler := apiAccess("test-only-admin", nil, mux)
	r := httptest.NewRequest("POST", "/api/admin-notices/test", strings.NewReader(`{"test_id":"test"}`))
	r.Header.Set("X-Incident-Token", "test-only-admin")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestAdminMailSuspensionOverridesEnabledConfiguration(t *testing.T) {
	t.Setenv("INCIDENT_ADMIN_MAIL_ENABLED", "true")
	t.Setenv("INCIDENT_ADMIN_MAIL_RELAY_KEY_FILE", "missing-and-must-not-be-read")
	store, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	svc, e := openAdminMail(filepath.Join(t.TempDir(), "state.json"), store)
	if e != nil || svc.enabled || svc.outbox != nil || adminMailImplementationEnabled {
		t.Fatal("suspension bypass", e)
	}
	sender := &noticeTestSender{}
	svc.enabled = true
	svc.sender = sender
	svc.collect(context.Background())
	if sender.calls.Load() != 0 || svc.readyForApproval("p", "o") {
		t.Fatal("suspended feature had side effects")
	}
	mux := http.NewServeMux()
	svc.register(mux)
	handler := apiAccess("test-only-admin", nil, mux)
	for _, method := range []string{"GET", "POST"} {
		path := "/api/admin-notices"
		if method == "POST" {
			path += "/test"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(`{"test_id":"suspended"}`))
		r.Header.Set("X-Incident-Token", "test-only-admin")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if method == "POST" && w.Code != 503 {
			t.Fatal("suspended send API usable", w.Code)
		}
		if method == "GET" && !strings.Contains(w.Body.String(), `"enabled":false`) {
			t.Fatal("UI can enable suspended feature")
		}
	}
	if sender.calls.Load() != 0 {
		t.Fatal("suspended send called")
	}
}
