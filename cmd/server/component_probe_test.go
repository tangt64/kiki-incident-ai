package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestComponentReport(t *testing.T) {
	sample := `{"gatewayd":["running","failed"],"journald":["running"],"auditd":["missing"],"node-exporter":["running","ready"],"prometheus":["running","ready"],"loki":["stopped","failed"],"alloy":["unknown","unknown"],"trivy":["available"],"oscap":["missing"]}`
	report, ok := componentReport([]byte(sample))
	if !ok || report["gatewayd"][1] != "failed" || report["trivy"][0] != "available" {
		t.Fatal(report)
	}
	for _, bad := range []string{"{}", strings.Replace(sample, "missing", "unexpected", 1), strings.Replace(sample, "gatewayd", "other", 1)} {
		if _, ok := componentReport([]byte(bad)); ok {
			t.Fatal("invalid data accepted")
		}
	}
}

func TestComponentProbeAuthorization(t *testing.T) {
	mux := http.NewServeMux()
	registerComponentProbe(mux, nil, nil, "test-admin")
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 403}, {"viewer", 403}, {"test-admin", 400}} {
		req := httptest.NewRequest("POST", "/api/nodes/demo-1/components", nil)
		req.Header.Set("X-Incident-Token", tc.token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatal(w.Code)
		}
	}
}
