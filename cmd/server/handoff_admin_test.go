package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandoffRuleEditor(t *testing.T) {
	t.Setenv(sshKeyEnvironment, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	c, _, _ := sweepFixture(t)
	users := &userRegistry{data: userData{Users: []localUser{{ID: "ops", Name: "운영자"}, {ID: "old", Disabled: true}}}}
	path := filepath.Join(t.TempDir(), "data")
	mux := http.NewServeMux()
	editor := registerHandoffEditor(mux, c, users, path)
	const hook = "https://example.invalid/incoming/secret-value"
	const endpoint = "/api/settings/handoff"
	rule := assignmentRule{Host: "node", Unit: "api.service", Steps: []assignment{
		{User: "ops", Email: "p@example.invalid", Minutes: 4},
		{Name: "2차", Webhook: hook, Minutes: 7},
		{Name: "팀장", Email: "lead@example.invalid", Minutes: 13},
	}}
	call := func(role, method string, body any, want int) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		url := endpoint
		if method == "POST" {
			url += "/preview"
		}
		req := httptest.NewRequest(method, url, bytes.NewReader(raw))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{ID: "user", Role: role})))
		if w.Code != want || strings.Contains(w.Body.String(), "secret-value") {
			t.Fatalf("unexpected response %d want %d or leaked secret", w.Code, want)
		}
		return w
	}
	for _, role := range []string{"", "viewer", "operator"} {
		for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
			call(role, method, nil, 403)
		}
	}
	first := map[string]any{"revision": "", "rule": rule}
	first["send"] = true
	call("admin", "PUT", first, 400)
	delete(first, "send")
	preview := call("admin", "POST", first, 200)
	var v struct {
		Unanswered, Acknowledged []escalationView
		Sent                     int
		Mode                     string
	}
	if json.Unmarshal(preview.Body.Bytes(), &v) != nil || v.Mode != "preview" || v.Sent != 0 || len(v.Unanswered) != 3 || len(v.Acknowledged) != 2 || v.Unanswered[2].Received.Sub(*v.Unanswered[0].Received) != 20*time.Minute {
		t.Fatal("preview")
	}
	if _, err := os.Stat(editor.path); !os.IsNotExist(err) {
		t.Fatal("preview wrote data")
	}
	for _, bad := range []assignmentRule{
		{Host: "absent", Steps: rule.Steps}, {Unit: "bad name", Steps: rule.Steps}, {Steps: []assignment{{Name: "X", Minutes: 0, Email: "a@example.org"}}},
		{Steps: []assignment{{Name: "X", Minutes: 10, Webhook: "http://example.invalid"}}},
		{Steps: []assignment{{User: "old", Minutes: 10, Email: "a@example.org"}}},
		{Steps: []assignment{{Name: "X", Minutes: 10, Email: "a@example.org"}, {Name: "Y", Minutes: 10, Email: "A@example.org"}}},
		{Steps: []assignment{{Name: "X", Minutes: 10, Keep: true}}},
	} {
		call("admin", "POST", map[string]any{"rule": bad}, 400)
	}
	save := call("admin", "PUT", first, 200)
	var saved assignmentPolicy
	if json.Unmarshal(save.Body.Bytes(), &saved) != nil || len(saved.Rules) != 1 || saved.Revision == "" || saved.Rules[0].ID == "" || !saved.Rules[0].Steps[1].Keep || saved.Rules[0].Steps[0].Name != "운영자" {
		t.Fatal("saved view")
	}
	raw, err := os.ReadFile(editor.path)
	if err != nil || bytes.Contains(raw, []byte("example.invalid")) || bytes.Contains(raw, []byte("secret-value")) {
		t.Fatal("configuration storage")
	}
	call("admin", "PUT", first, 409)
	first["revision"] = saved.Revision
	call("admin", "PUT", first, 409)
	c.sweep.alerts = nil
	mux = http.NewServeMux()
	reopened := registerHandoffEditor(mux, c, users, path)
	call("admin", "GET", nil, 200)
	h := reopened.service
	route := h.cfg.route("node", "api.service")
	if h.cfg.Send || h.status().Mode != "preview" || route.Secondary.Webhook != hook || route.Wait != 4 || !route.canRespond(issuedToken{Role: "operator", ID: "ops"}) {
		t.Fatal("restart")
	}
	edit := saved.Rules[0]
	edit.Steps[1].Minutes = 9
	first["rule"] = edit
	call("admin", "PUT", first, 200)
	if h.cfg.Routes[0].Secondary.Webhook != hook || h.cfg.Routes[0].Secondary.After != 9 {
		t.Fatal("lost webhook")
	}
	edit.Steps[1].Keep = false
	edit.Steps[1].Email = "second@example.invalid"
	first["revision"] = reopened.current.Revision
	first["rule"] = edit
	call("admin", "PUT", first, 200)
	if h.cfg.Routes[0].Secondary.Webhook != "" {
		t.Fatal("webhook not removed")
	}
	first["revision"] = reopened.current.Revision
	call("admin", "DELETE", first, 200)
	if len(h.cfg.Routes) != 0 || h.status().Mode != "off" {
		t.Fatal("delete")
	}
}
func TestHandoffEditorDoesNotAlterFileDelivery(t *testing.T) {
	h, c, _, _, path := handoffFixture(t, "https://example.invalid/private", true)
	c.sweep.alerts = h
	mux := http.NewServeMux()
	registerHandoffEditor(mux, c, &userRegistry{}, path)
	req := httptest.NewRequest("PUT", "/api/settings/handoff", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "admin"})))
	if w.Code != 409 || c.sweep.alerts != h || !h.cfg.Send {
		t.Fatal("external configuration replaced")
	}
}
