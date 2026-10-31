package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceApprovalThroughAccessMiddlewareKeepsStrictSchemaAndActor(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	handler := apiAccess("test-root", nil, mux)
	v := f.o.store.ServiceRecoveryView(f.p.ID)
	send := func(body map[string]any) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/recovery/approve", strings.NewReader(string(data)))
		r.Header.Set("X-Incident-Token", "test-root")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	body := map[string]any{"ttl_seconds": 3600, "profile_version": v.Profile.Version, "observation_id": v.Observation.ID}
	if w := send(body); w.Code != 200 || strings.Contains(w.Body.String(), "credential_binding") {
		t.Fatal(w.Code, w.Body.String())
	}
	if grant := f.o.store.ServiceRecoveryView(f.p.ID).Grant; grant.ApprovedBy != "root-admin (root)" || grant.ProfileVersion != v.Profile.Version {
		t.Fatal(grant)
	}
	body["engineer"] = "forged"
	if w := send(body); w.Code != 400 {
		t.Fatal("unsupported actor field accepted", w.Code, w.Body.String())
	}
}

func TestApprovalIdentityUsesOnlyRouteSchema(t *testing.T) {
	for _, path := range []string{"/api/incidents/x/approve", "/api/tasks/x/approve", "/api/incidents/x/feedback", "/api/incidents/x/remediation/authorize-auto"} {
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(path, "/authorize-auto") {
				var body struct {
					Operator string `json:"operator"`
				}
				if !decode(w, r, &body) {
					return
				}
				if body.Operator != "root-admin (root)" {
					t.Error("wrong actor")
				}
			} else {
				var body struct {
					Engineer string `json:"engineer"`
				}
				if !decode(w, r, &body) {
					return
				}
				if body.Engineer != "root-admin (root)" {
					t.Error("wrong actor")
				}
			}
			w.WriteHeader(200)
		})
		req := httptest.NewRequest("POST", path, strings.NewReader("{}"))
		req.Header.Set("X-Incident-Token", "root-secret")
		w := httptest.NewRecorder()
		apiAccess("root-secret", nil, next).ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}
