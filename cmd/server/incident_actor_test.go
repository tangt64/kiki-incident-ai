package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFeedbackIgnoresSpoofedEngineer(t *testing.T) {
	mux := http.NewServeMux()
	var got map[string]any
	mux.HandleFunc("POST /api/incidents/{id}/feedback", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(200)
	})
	req := httptest.NewRequest("POST", "/api/incidents/inc-test/feedback", strings.NewReader(`{"engineer":"spoofed name","resolution":"verified state","verified":true}`))
	req.Header.Set("X-Incident-Token", "test-root")
	out := httptest.NewRecorder()
	apiAccess("test-root", nil, mux).ServeHTTP(out, req)
	if out.Code != 200 || got["engineer"] != "root-admin (root)" {
		t.Fatal("feedback actor not authenticated", out.Code, got)
	}
	if got["resolution"] != "verified state" || got["verified"] != true {
		t.Fatal("feedback data changed", got)
	}
}
