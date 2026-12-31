package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandoverReadOnly(t *testing.T) {
	v := handoverView{Token: "test-only", At: time.Now(), Views: map[string]json.RawMessage{"/api/agent/status": json.RawMessage(`{"running":false}`)}}
	for _, tc := range []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/health", "", 202}, {"GET", "/api/session", "", 401}, {"GET", "/api/session", "test-only", 200},
		{"GET", "/api/agent/status", "bad", 401}, {"GET", "/api/agent/status", "test-only", 200},
		{"POST", "/api/agent/status", "test-only", 405}, {"GET", "/api/settings/handoff", "test-only", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("X-Incident-Token", tc.token)
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc, w.Code)
		}
	}
}
