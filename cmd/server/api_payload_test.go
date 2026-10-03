package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncidentSummaryDoesNotCarryLargeBodies(t *testing.T) {
	huge := strings.Repeat("障害ログ", 1<<20)
	original := core.Incident{ID: "i", Diagnosis: huge, ActionProposal: huge, Feedback: []core.Feedback{{Resolution: huge}}, RunbookRuns: []core.RunbookRun{{Output: huge, ExitCode: 2}}}
	for i := 0; i < 100; i++ {
		original.Evidence = append(original.Evidence, core.Evidence{Message: huge, Severity: "error"})
	}
	summary := summarizeIncident(original)
	b, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 12000 {
		t.Fatalf("summary is too large: %d", len(b))
	}
	if summary.EvidenceCount != 100 || len(summary.Evidence) != 3 || summary.RunbookRuns[0].ExitCode != 2 || summary.RunbookRuns[0].Output != "" {
		t.Fatal("summary metadata lost")
	}
	if original.Evidence[0].Message != huge || original.RunbookRuns[0].Output != huge || original.Feedback[0].Resolution != huge {
		t.Fatal("stored incident was mutated")
	}
	if !json.Valid(b) {
		t.Fatal("invalid UTF-8 preview")
	}
}
func TestAPICompression(t *testing.T) {
	payload := strings.Repeat("response", 2000)
	h := compressAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(409)
		io.WriteString(w, payload)
	}))
	for _, tc := range []struct {
		method, accept string
		compressed     bool
	}{{"GET", "gzip", true}, {"GET", "gzip;q=0", false}, {"GET", "", false}, {"POST", "gzip", false}} {
		r := httptest.NewRequest(tc.method, "/api/incidents", nil)
		r.Header.Set("Accept-Encoding", tc.accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 409 {
			t.Fatal("status lost")
		}
		body := w.Body.Bytes()
		if tc.compressed {
			if w.Header().Get("Content-Encoding") != "gzip" || len(body) >= len(payload) {
				t.Fatal("compression missing")
			}
			z, e := gzip.NewReader(bytes.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			body, e = io.ReadAll(z)
			z.Close()
			if e != nil {
				t.Fatal(e)
			}
		} else if w.Header().Get("Content-Encoding") != "" {
			t.Fatal("unexpected compression")
		}
		if string(body) != payload {
			t.Fatal("payload changed")
		}
	}
}
func TestAgentFeedCursor(t *testing.T) {
	s, e := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if e != nil {
		t.Fatal(e)
	}
	first, e := s.AddAgentMessage(core.AgentMessage{Role: "observer", Text: "one"})
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerAgentFeed(mux, s, func() any { return map[string]any{"running": true} })
	get := func(cursor string) (int, bool) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/agent/feed?after="+cursor, nil))
		var data struct {
			Messages []core.AgentMessage `json:"messages"`
			Reset    bool                `json:"reset"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &data); e != nil {
			t.Fatal(e)
		}
		return len(data.Messages), data.Reset
	}
	if n, reset := get(""); n != 1 || !reset {
		t.Fatal("initial window missing")
	}
	if n, reset := get(first.ID); n != 0 || reset {
		t.Fatal("unchanged poll repeated messages")
	}
	if _, e = s.AddAgentMessage(core.AgentMessage{Role: "auditor", Text: "two"}); e != nil {
		t.Fatal(e)
	}
	if n, reset := get(first.ID); n != 1 || reset {
		t.Fatal("delta missing")
	}
	if n, reset := get("expired"); n != 2 || !reset {
		t.Fatal("expired cursor must reset")
	}
}
