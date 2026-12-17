package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRotationApproval(t *testing.T) {
	c, _, _ := sweepFixture(t)
	i, e := c.store.RecordServiceFailure("node", "logrotate.service", core.Evidence{Source: "systemd", Time: time.Now().UTC(), Message: "Failed with result"})
	if e != nil {
		t.Fatal(e)
	}
	c.runbooks.execution = true
	c.runbooks.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return []byte("failed"), nil }
	h := rotationHandler{c: c, pending: map[string]rotationTicket{}}
	count := 0
	remaining := ""
	policyConfirmed := false
	later := false
	h.run = func(_ context.Context, _ string, _ sshCredential, d string, _ bool) (rotationResult, error) {
		if d == "" {
			return rotationResult{State: "preview", Remaining: remaining, Digest: strings.Repeat("a", 64)}, nil
		}
		count++
		return rotationResult{State: "verified"}, nil
	}
	req := func(ticket string, code int) string {
		raw, _ := json.Marshal(map[string]any{"id": i.ID, "approve": ticket != "", "ticket": ticket, "confirm_policy": policyConfirmed, "keep_later": later})
		r := httptest.NewRequest("POST", "/api/autopilot/rotation-repair", strings.NewReader(string(raw)))
		w := httptest.NewRecorder()
		h.serve(w, r)
		if w.Code != code {
			t.Fatal(w.Code, w.Body)
		}
		var res rotationResult
		json.Unmarshal(w.Body.Bytes(), &res)
		return res.Ticket
	}
	mux := http.NewServeMux()
	c.registerRotation(mux, "admin-proof")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/autopilot/rotation-repair", nil))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	req("bad", 409)
	k := req("", 200)
	if k == "" {
		t.Fatal("preview")
	}
	c.automation.value.PolicyVersion = "changed"
	req(k, 409)
	k = req("", 200)
	req(k, 200)
	req(k, 409)
	remaining = "/var/log/boot.log"
	k = req("", 200)
	req(k, 409)
	k = req("", 200)
	policyConfirmed = true
	later = true
	req(k, 409)
	k = req("", 200)
	req(k, 200)
	live, _ := c.store.Get(i.ID)
	if count != 2 || live.Status == "resolved" || len(live.RunbookRuns) != 2 {
		t.Fatal(count, live.Status)
	}
}
