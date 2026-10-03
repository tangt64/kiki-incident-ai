package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
