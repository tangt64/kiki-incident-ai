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

func TestHandoffChannelControl(t *testing.T) {
	t.Setenv(sshKeyEnvironment, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	c, _, _ := sweepFixture(t)
	path := filepath.Join(t.TempDir(), "example")
	var mux *http.ServeMux
	var e *handoffEditor
	reload := func() {
		c.sweep.alerts = nil
		mux = http.NewServeMux()
		e = registerHandoffEditor(mux, c, &userRegistry{}, path)
		if e.problem != "" {
			t.Fatal(e.problem)
		}
	}
	reload()
	call := func(method string, fields map[string]any, want int) map[string]any {
		t.Helper()
		fields["revision"] = e.current.Revision
		endpoint := "/api/settings/handoff"
		if method == "POST" {
			endpoint += "/preview"
		}
		data, _ := json.Marshal(fields)
		r := httptest.NewRequest(method, endpoint, bytes.NewReader(data))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "admin"})))
		if w.Code != want || strings.Contains(w.Body.String(), "SECRET") {
			t.Fatalf("unexpected status %d or secret exposure, expected %d", w.Code, want)
		}
		var v map[string]any
		if want == 200 && json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal("invalid response")
		}
		return v
	}
	on := map[string]any{"enable": true, "confirm": true}
	call("PUT", on, 400)
	ch := channelSettings{Address: "smtp.example.invalid:465", User: "mailer", Password: "SECRET", From: "kiki@example.invalid", Implicit: true, Webhook: "https://example.invalid/SECRET", BaseURL: "https://console.example.invalid"}
	v := call("POST", map[string]any{"channels": ch}, 200)
	if v["sent"] != float64(0) || e.current.Revision != "" || e.service.cfg.Send {
		t.Fatal("preview changed state")
	}
	if _, err := os.Stat(e.path); !os.IsNotExist(err) {
		t.Fatal("wrote policy")
	}
	call("PUT", map[string]any{"channels": ch, "enable": true, "confirm": true}, 400)
	call("PUT", map[string]any{"channels": ch}, 200)
	b, _ := os.ReadFile(e.path)
	if len(b) == 0 || bytes.Contains(b, []byte("SECRET")) {
		t.Fatal("unencrypted settings")
	}
	reload()
	keep := ch.public()
	keep.Address = "new.example.invalid:465"
	call("PUT", map[string]any{"channels": keep}, 400)
	call("PUT", map[string]any{"channels": ch.public()}, 200)
	rule := assignmentRule{Host: "node", Steps: []assignment{{Shared: true, Name: "ops", Minutes: 1}, {Name: "lead", Email: "lead@example.invalid", Minutes: 2}}}
	call("POST", map[string]any{"rule": rule}, 200)
	call("PUT", map[string]any{"rule": rule}, 200)
	call("PUT", map[string]any{"enable": true}, 400)
	call("POST", on, 400)
	before := e.service.revision
	call("PUT", on, 200)
	h := e.service
	if !h.cfg.Send || h.cfg.Routes[0].Webhook != ch.Webhook || !h.cfg.SMTP.Implicit || h.cfg.SMTP.Password != ch.Password || !h.cfg.SMTP.web {
		t.Fatal("settings lost")
	}
	if !h.process(context.Background(), c, handoffRound{revision: before, policy: c.automation.get().PolicyVersion}, time.Now()) || h.status().Checked != nil {
		t.Fatal("stale preview job")
	}
	h.records["prior"] = handoffRecord{State: handoffAccepted}
	if !h.save() {
		t.Fatal("ledger")
	}
	call("PUT", map[string]any{"channels": ch}, 409)
	call("DELETE", map[string]any{"rule": e.current.Rules[0]}, 409)
	call("POST", map[string]any{"channels": ch.public()}, 200)
	reload()
	if !e.service.cfg.Send || e.service.records["prior"].State != handoffAccepted {
		t.Fatal("live ledger reload")
	}
	call("PUT", map[string]any{"enable": false}, 200)
	if e.service.cfg.Send || len(e.service.records) > 0 {
		t.Fatal("disable")
	}
	call("PUT", on, 200)
	if e.service.records["prior"].State != handoffAccepted {
		t.Fatal("duplicate suppression lost")
	}
	if os.WriteFile(e.service.path, []byte("{"), 0600) != nil {
		t.Fatal("fixture")
	}
	reload()
	if e.service.cfg.Send || e.service.status().Mode != "storage_error" {
		t.Fatal("invalid ledger must stop send")
	}
	call("PUT", map[string]any{"enable": false}, 200)
	call("PUT", on, 503)
}

func TestHandoffUnsafeChannels(t *testing.T) {
	for _, s := range []channelSettings{
		{Webhook: "http://example.invalid/hook"}, {Webhook: "https://127.0.0.1/a"}, {Webhook: "https://[::1]/a"}, {Webhook: "https://169.254.169.254/"}, {Webhook: "https://10.1.2.3/"}, {Address: "localhost:587", From: "a@example.org"}, {Address: "smtp.example.org:587", From: "a@example.org", User: "u"}, {BaseURL: "https://example.org/?secret=1"},
	} {
		if s.merge(channelSettings{}) == nil {
			t.Fatal("unsafe or incomplete transport accepted")
		}
	}
}
