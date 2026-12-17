package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalSessionInference(t *testing.T) {
	for _, scenario := range []string{"close", "archive", "recent", "repeat", "auth-failed", "live", "bad-json", "model-hold", "wrong-user", "missing", "paused"} {
		t.Run(scenario, func(t *testing.T) {
			c, _, count := autonomyFixture(t, "autonomous")
			now := time.Now().UTC()
			seen := now.Add(-60 * 24 * time.Hour)
			if scenario == "recent" {
				seen = now.Add(-time.Hour)
			}
			msg := "tester : a password is required ; COMMAND=/bin/private"
			if scenario == "archive" {
				msg = "error: unix_listener: cannot bind to path /tmp/private: Address already in use"
			}
			i := core.Incident{ID: "session", Host: "node", NodeID: "gen", Key: "node|session-5.scope", Unit: "session-5.scope", FirstSeen: seen, LastSeen: seen, Status: "open", Evidence: []core.Evidence{{Message: msg, Time: seen}}}
			state := core.State{RegisteredNodes: []core.RegisteredNode{{ID: "gen", Host: "node", Address: "127.0.0.1", RegisteredAt: seen.Add(-time.Hour)}}, Incidents: []core.Incident{i}}
			if scenario == "repeat" {
				other := i
				other.ID = "again"
				other.Evidence = []core.Evidence{{Message: msg, Time: now}}
				state.Incidents = append(state.Incidents, other)
			}
			data, err := json.Marshal(state)
			path := filepath.Join(t.TempDir(), "store.json")
			if err != nil || os.WriteFile(path, data, 0600) != nil {
				t.Fatal("fixture")
			}
			store, err := core.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			c.store = store
			c.runbooks.store = store
			user := "tester"
			if scenario == "wrong-user" {
				user = "other"
			}
			c.runbooks.credentials = &sshCredentialStore{items: map[string]sshCredential{"node": {User: user}}}
			c.sweep = &recoverySweep{ctx: context.Background()}
			c.automation.value.NonSystemd = true
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				json.NewDecoder(r.Body).Decode(&payload)
				raw, _ := json.Marshal(payload)
				if strings.Contains(string(raw), "private") {
					t.Error("leaked raw data")
				}
				action := "close"
				if scenario == "archive" {
					action = "archive"
				}
				if scenario == "model-hold" {
					action = "hold"
				}
				if scenario == "paused" {
					c.automation.mu.Lock()
					c.automation.value.Paused = true
					c.automation.mu.Unlock()
				}
				body, _ := json.Marshal(map[string]string{"decision": action, "cause": "이전 세션 오류"})
				if scenario == "bad-json" {
					body = []byte("not-json")
				}
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(body)}}}})
			}))
			defer server.Close()
			c.llm = &llmSettings{value: llmConfig{URL: server.URL + "/v1/chat/completions", Model: "local"}}
			if os.Getenv("KIKI_LOCAL_SESSION_SMOKE") == "1" && (scenario == "close" || scenario == "archive") {
				c.llm.value = llmConfig{URL: "http://127.0.0.1:8080/v1/chat/completions", Model: "kiki-ops"}
			}
			c.runbooks.taskRemote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
				if args[0] == "env" {
					if scenario == "auth-failed" {
						return []byte("1"), nil
					}
					return []byte("0"), nil
				}
				boot := now.Add(-time.Minute).Unix()
				if scenario == "live" {
					boot = seen.Unix() - 10
				}
				f := targetFacts{Boot: boot, Journal: scenario != "missing", PS: true, Systemd: true, Owners: []string{"worker"}}
				if scenario == "repeat" {
					return json.Marshal([]targetFacts{f, f})
				}
				return json.Marshal([]targetFacts{f})
			}
			c.sweepPass(context.Background(), c.automation.get(), "all", []core.NodeInspection{{Host: "node", Status: "normal", At: now}})
			again, err := core.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := again.Get(i.ID)
			scope, _ := core.IncidentScope(got, true, time.Now())
			if (got.Status == "resolved") != (scenario == "close") || (scope == "history") != (scenario == "archive") || got.Observation == nil || *count != 0 {
				t.Fatal(scope, got.Status, got.AgentReview, c.sweep.snapshot().Rows)
			}
			if scenario == "archive" {
				again.Ingest(strings.NewReader(`{"_HOSTNAME":"node","_SYSTEMD_UNIT":"session-5.scope","PRIORITY":"3","MESSAGE":"new failure"}`), "journal", "node", 1)
				again.Correlate()
				got, _ = again.Get(i.ID)
				if got.AgentReview != nil {
					t.Fatal("recurrence still archived")
				}
			}
		})
	}
}
