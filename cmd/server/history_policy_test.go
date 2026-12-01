package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventArchiveCleanupRequiresReviewAndProtectsOtherData(t *testing.T) {
	t.Setenv("INCIDENT_EVENT_ARCHIVE_LIMIT_BYTES", "104857600")
	path := filepath.Join(t.TempDir(), "incidents.json")
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("fixture", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	stateBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := path + ".event-archives"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, mib int64, days int) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, mib<<20); err != nil {
			t.Fatal(err)
		}
		at := time.Now().AddDate(0, 0, -days)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	write("events-z-old.json.gz", 20, 4)
	write("events-a-new.json.gz", 60, 1)
	write("other.json.gz", 1, 8)
	evidence := path + ".evidence-archives"
	if err := os.Mkdir(evidence, 0700); err != nil {
		t.Fatal(err)
	}
	keptEvidence := filepath.Join(evidence, "evidence-old.json.gz")
	if err := os.WriteFile(keptEvidence, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerHistoryPolicy(mux, store, "test-admin")
	request := func(method, suffix, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		in := httptest.NewRequest(method, "/api/history/archives/"+suffix, strings.NewReader(body))
		in.Header.Set("X-Incident-Token", token)
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, in)
		if out.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, suffix, out.Code, want, out.Body)
		}
		return out
	}
	request("GET", "cleanup-preview", "operator", "", 403)
	request("POST", "cleanup", "operator", "{}", 403)
	preview := func() core.EventArchiveCleanupPlan {
		t.Helper()
		out := request("GET", "cleanup-preview", "test-admin", "", 200)
		var plan core.EventArchiveCleanupPlan
		if err := json.Unmarshal(out.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan := preview()
	if len(plan.Files) != 1 || plan.Files[0].Name != "events-z-old.json.gz" || plan.ReclaimBytes != 20<<20 {
		t.Fatalf("wrong cleanup target: %+v", plan)
	}
	body := func(revision string) string { return `{"confirm":true,"revision":"` + revision + `"}` }
	request("POST", "cleanup", "test-admin", "{}", 400)
	write("events-latest.json.gz", 1, 0)
	request("POST", "cleanup", "test-admin", body(plan.Revision), 409)
	if _, err := os.Stat(filepath.Join(dir, plan.Files[0].Name)); err != nil {
		t.Fatal("stale preview deleted a file", err)
	}
	newPlan := preview()
	out := request("POST", "cleanup", "test-admin", body(newPlan.Revision), 200)
	var result core.EventArchiveCleanupResult
	if err := json.Unmarshal(out.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Removed != 1 || result.ReclaimedBytes != 20<<20 || result.RemainingBytes != 61<<20 || result.Incomplete {
		t.Fatalf("wrong result: %+v", result)
	}
	if _, err := os.Stat(filepath.Join(dir, "events-z-old.json.gz")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old archive was not removed: %v", err)
	}
	for _, file := range []string{path, keptEvidence, filepath.Join(dir, "other.json.gz"), filepath.Join(dir, "events-a-new.json.gz"), filepath.Join(dir, "events-latest.json.gz")} {
		if _, err := os.Stat(file); err != nil {
			t.Fatal("expected surviving data", err)
		}
	}
	if stateAfter, err := os.ReadFile(path); err != nil || !bytes.Equal(stateBefore, stateAfter) {
		t.Fatalf("incident store changed: %v", err)
	}
	if plan := preview(); len(plan.Files) != 0 || plan.Revision != "" {
		t.Fatalf("cleanup offered below 80%%: %+v", plan)
	}
	request("POST", "cleanup", "test-admin", body(newPlan.Revision), 409)
}
