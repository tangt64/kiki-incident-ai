package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kiki-incident-ai/internal/service"
)

func TestServiceUIRoleCapabilitiesAndReadOnlyViews(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		t.Fatal("dashboard GET performed SSH")
		return nil, nil
	}
	runtime := newServiceRecovery(o, nil, false)
	o.recovery = runtime
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	registerServiceRecovery(mux, runtime)
	for _, role := range []string{"admin", "operator", "viewer", ""} {
		t.Run(role, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/service-profiles", nil)
			r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			var data struct {
				Capabilities map[string]any `json:"capabilities"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]bool{"manage_profiles": role == "admin", "inspect": role == "admin" || role == "operator", "manage_recovery": role == "admin"} {
				if data.Capabilities[key] != want {
					t.Fatalf("%s: got %v want %v", key, data.Capabilities[key], want)
				}
			}
			for _, path := range []string{"/api/service-observer", "/api/service-recovery", "/api/service-profiles/" + p.ID + "/recovery", "/api/service-profiles/" + p.ID + "/observations?limit=100"} {
				w = httptest.NewRecorder()
				mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				if w.Code != 200 {
					t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
				}
				if strings.Contains(w.Body.String(), "credential_binding") {
					t.Fatal("credential binding disclosed")
				}
				if strings.HasSuffix(path, "/recovery") && (!strings.Contains(w.Body.String(), `"user":"alice"`) || !strings.Contains(w.Body.String(), `"address":"192.0.2.10"`)) {
					t.Fatal(w.Body.String())
				}
			}
			if role == "admin" {
				return
			}
			for _, change := range [][2]string{{"PUT", ""}, {"DELETE", ""}, {"POST", "/recovery/approve"}, {"POST", "/recovery/revoke"}, {"POST", "/recover"}} {
				r = httptest.NewRequest(change[0], "/api/service-profiles/"+p.ID+change[1], strings.NewReader(`{}`))
				r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
				w = httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				if w.Code != 403 {
					t.Fatalf("%s %s: %d", change[0], change[1], w.Code)
				}
			}
		})
	}
}

func TestServiceUIProfileReviewRejectsOverwritesAndStaleDeletes(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	send := func(method, match, create string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(p)
		r := httptest.NewRequest(method, "/api/service-profiles/"+p.ID, strings.NewReader(string(b)))
		r.Header.Set("If-Match", match)
		r.Header.Set("If-None-Match", create)
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "admin"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := send("PUT", "", "*"); w.Code != 412 {
		t.Fatal("new profile overwrote existing ID", w.Code, w.Body.String())
	}
	p.Name = "reviewed update"
	if w := send("PUT", `"`+p.Version+`"`, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	p.Name = "obsolete editor"
	if w := send("PUT", `"`+p.Version+`"`, ""); w.Code != 412 {
		t.Fatal("stale review overwrote profile", w.Code, w.Body.String())
	}
	if w := send("DELETE", `"`+p.Version+`"`, ""); w.Code != 412 {
		t.Fatal("stale review deleted profile", w.Code, w.Body.String())
	}
	current, _ := o.store.ServiceProfile(p.ID)
	if current.Name != "reviewed update" {
		t.Fatal(current)
	}
}

func TestServiceUIManualRecoveryUsesReviewedVersionObservationAndGrant(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	v := f.o.store.ServiceRecoveryView(f.p.ID)
	review := service.RecoveryReview{ProfileVersion: v.Profile.Version, ObservationID: v.Observation.ID, GrantID: v.Grant.ID}
	reads := f.reads.Load()
	send := func(in service.RecoveryReview) *httptest.ResponseRecorder {
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/recover", strings.NewReader(string(b)))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "admin"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, field := range []string{"version", "observation", "approval"} {
		stale := review
		switch field {
		case "version":
			stale.ProfileVersion = "old"
		case "observation":
			stale.ObservationID = "old"
		case "approval":
			stale.GrantID = "old"
		}
		if w := send(stale); w.Code != 409 {
			t.Fatal(field, w.Code, w.Body.String())
		}
	}
	if f.reads.Load() != reads || f.executed.Load() != 0 {
		t.Fatal("stale review reached remote execution")
	}
	if w := send(review); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"verified"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if f.executed.Load() != 1 {
		t.Fatal(f.executed.Load())
	}
}
