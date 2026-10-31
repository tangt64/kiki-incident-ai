package main

import (
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryPruneRequiresAdminAndStrictRequests(t *testing.T) {
	s, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerHistoryPrune(mux, s, "root")
	for _, path := range []string{"/api/settings/history/nodes", "/api/settings/history/preview", "/api/settings/history/export", "/api/settings/history/apply", "/api/settings/history/export/prune-0123456789abcdef"} {
		method := "POST"
		if strings.HasSuffix(path, "nodes") || strings.Contains(path, "/export/prune-") {
			method = "GET"
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/settings/history/preview", strings.NewReader(`{"options":{"hosts":["missing"],"before":"`+time.Now().AddDate(0, 0, -30).Format(time.RFC3339)+`"}}`))
	r.Header.Set("X-Incident-Token", "root")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
}
