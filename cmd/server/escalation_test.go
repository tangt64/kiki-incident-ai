package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func handoffFixture(t *testing.T, url string, send bool) (*handoffService, *conversationCoordinator, handoffRound, string, string) {
	t.Helper()
	c, a, b := sweepFixture(t)
	dir := t.TempDir()
	file, path := filepath.Join(dir, "secret"), filepath.Join(dir, "data")
	cfg := handoffConfig{BaseURL: "https://console.example.org", Send: send, WaitMinutes: 10, Routes: []handoffRoute{{Host: a.Host, Webhook: url}}}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	h := openHandoff(file, path)
	if h.rounds == nil {
		t.Fatal(h.status())
	}
	r := handoffRound{rows: map[string]recoveryReview{}, policy: c.automation.get().PolicyVersion}
	for _, i := range []core.Incident{a, b} {
		r.rows[i.ID] = recoveryReview{ID: i.ID, Owner: i.ID, Stage: "hold", At: time.Now().UTC(), Reason: "RAW-SECRET"}
	}
	return h, c, r, file, path
}

func TestHandoffScheduledPreview(t *testing.T) {
	h, c, _, _, path := handoffFixture(t, "https://example.invalid/hooks/private", false)
	c.sweep.alerts = h
	c.sweep.nextResourceScan = time.Now().Add(time.Hour)
	c.runReview(context.Background(), c.automation.get(), "all", nil, false)
	if len(h.rounds) != 0 {
		t.Fatal("manual reassessment queued a notification")
	}
	c.runReview(context.Background(), c.automation.get(), "all", nil, true)
	select {
	case r := <-h.rounds:
		now := time.Now().UTC()
		h.process(context.Background(), c, r, now)
		if h.status().Waiting == 0 {
			t.Fatal(h.status())
		}
		h.process(context.Background(), c, r, now.Add(11*time.Minute))
		if h.status().Due == 0 || h.status().Accepted != 0 {
			t.Fatal(h.status())
		}
		if _, err := os.Stat(path + ".handoff.json"); !os.IsNotExist(err) {
			t.Fatal("preview touched delivery ledger")
		}
	default:
		t.Fatal("missing scheduled handoff")
	}
}

func TestHandoffDeliveryOnceAcrossRestart(t *testing.T) {
	var calls atomic.Int32
	var body atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]string
		if r.Method != "POST" || r.URL.Path != "/secret" || json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 1 {
			t.Error("unexpected webhook request")
		}
		body.Store(payload["text"])
		calls.Add(1)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	h, c, r, file, path := handoffFixture(t, srv.URL+"/secret", true)
	h.transport = srv.Client().Transport
	now := time.Now().UTC()
	ctx := context.Background()
	if !h.process(ctx, c, r, now) || calls.Load() != 0 || h.status().Waiting == 0 {
		t.Fatal(h.status())
	}
	h = openHandoff(file, path)
	h.transport = srv.Client().Transport
	if !h.process(ctx, c, r, now.Add(11*time.Minute)) || calls.Load() != 1 || h.status().Accepted == 0 {
		t.Fatal(h.status(), calls.Load())
	}
	got := body.Load().(string)
	if !strings.Contains(got, "blocked.service") || !strings.Contains(got, "/#incidents") || strings.Contains(got, "RAW-SECRET") || strings.Contains(got, "configuration error") {
		t.Fatal(got)
	}
	h = openHandoff(file, path)
	h.transport = srv.Client().Transport
	h.process(ctx, c, r, now.Add(time.Hour))
	if calls.Load() != 1 {
		t.Fatal("resent after restart")
	}
	raw, _ := os.ReadFile(h.path)
	view, _ := json.Marshal(h.status())
	for _, s := range []string{"secret", "blocked.service", "https://", "inc-"} {
		if strings.Contains(string(raw)+string(view), s) {
			t.Fatal("sensitive data persisted")
		}
	}
}

func TestHandoffImmediateFailureAndRateLimit(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(429)
	}))
	defer srv.Close()
	h, c, r, _, _ := handoffFixture(t, srv.URL, true)
	h.transport = srv.Client().Transport
	now := time.Now().UTC()
	for _, i := range c.store.List() {
		if i.Unit != "ready.service" {
			delete(r.rows, i.ID)
			continue
		}
		if err := c.store.RecordRunbook(i.ID, core.RunbookRun{At: now, Mode: "execute", Runbook: autoRepairRunbookID, ExitCode: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, minutes := range []int{0, 1, 5, 10, 15, 60} {
		h.process(context.Background(), c, r, now.Add(time.Duration(minutes)*time.Minute))
		if minutes == 0 && h.status().Retry != 1 {
			t.Fatal(h.status())
		}
	}
	if calls.Load() != 3 || h.status().Failed != 1 {
		t.Fatal(calls.Load(), h.status())
	}
}

func TestHandoffSafety(t *testing.T) {
	h, c, r, file, path := handoffFixture(t, "https://example.invalid/private", false)
	now := time.Now().UTC()
	c.automation.value.Paused = true
	h.process(context.Background(), c, r, now)
	if h.status().Checked != nil {
		t.Fatal("paused")
	}
	c.automation.value.Paused = false
	c.automation.value.ExcludedServices = []string{"blocked.service", "ready.service"}
	h.process(context.Background(), c, r, now)
	if len(h.records) > 0 {
		t.Fatal("excluded")
	}
	i := c.store.List()[0]
	row := r.rows[i.ID]
	d := autopilotDecision{ID: i.ID, LastSeen: i.LastSeen, State: "blocked", Scope: "current"}
	if handoffReason(d, row, i) == "" {
		t.Fatal("missing handoff")
	}
	for _, variant := range []string{"demo", "live", "validation", "resolved", "new", "running", "history", "other", "group", "ready", "review", "closed"} {
		v, a, b := i, d, row
		switch variant {
		case "demo":
			v.Demo = true
		case "live":
			v.EvidenceLiveDemo = true
		case "validation":
			v.Environment = "validation"
		case "resolved":
			v.Status = "resolved"
		case "new":
			v.LastSeen = now.Add(time.Second)
		case "running", "ready":
			a.State = variant
		case "history", "review":
			a.Scope = variant
		case "other":
			b.Owner = "another"
		case "group", "closed":
			b.Stage = variant
		}
		if handoffReason(a, b, v) != "" {
			t.Error(variant)
		}
	}
	if openHandoff("", path) != nil {
		t.Fatal("must be opt in")
	}
	for _, bad := range []string{`{"routes":[{"webhook":"http://example.org"}]}`, `{"routes":[{"webhook":"https://user@host"}]}`, `{"routes":[{"email":"me@example.org\r\nBcc:other@example.org"}]}`, `{"sEndNow":true}`} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if openHandoff(file, path).status().Mode != "config_error" {
			t.Fatal(bad)
		}
	}
	cfg := handoffConfig{Routes: []handoffRoute{{Email: "fallback"}, {Unit: "service", Email: "unit"}, {Host: "node", Email: "host"}, {Host: "node", Unit: "service", Email: "both"}}}
	if cfg.route("node", "service").Email != "both" || cfg.route("node", "x").Email != "host" || cfg.route("x", "service").Email != "unit" || cfg.route("x", "y").Email != "fallback" {
		t.Fatal("routing")
	}
}

func TestHandoffNoRedirectOrUncertainRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/reject", 307)
			return
		}
		w.WriteHeader(503)
	}))
	defer srv.Close()
	h, c, r, _, _ := handoffFixture(t, srv.URL, true)
	h.transport = srv.Client().Transport
	if h.deliver(context.Background(), handoffDestination{"webhook", srv.URL + "/redirect"}, "test") != handoffFailed || calls.Load() != 1 {
		t.Fatal("redirect followed")
	}
	for _, n := range []int{0, 15, 40} {
		h.process(context.Background(), c, r, time.Now().Add(time.Duration(n)*time.Minute))
	}
	if calls.Load() != 2 || h.status().Unknown == 0 {
		t.Fatal(calls.Load(), h.status())
	}
}

func TestHandoffSMTPStartTLS(t *testing.T) {
	ca := httptest.NewTLSServer(http.NotFoundHandler())
	defer ca.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		conn, e := l.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		rd := textproto.NewReader(bufio.NewReader(conn))
		fmt.Fprint(conn, "220 localhost ready\r\n")
		encrypted := false
		for {
			line, e := rd.ReadLine()
			if e != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO "):
				fmt.Fprint(conn, "250-localhost\r\n250 STARTTLS\r\n")
			case line == "STARTTLS":
				fmt.Fprint(conn, "220 go\r\n")
				conn = tls.Server(conn, &tls.Config{Certificates: ca.TLS.Certificates})
				rd = textproto.NewReader(bufio.NewReader(conn))
				encrypted = true
			case !encrypted:
				return
			case line == "DATA":
				fmt.Fprint(conn, "354 data\r\n")
				msg, _ := rd.ReadDotBytes()
				got <- string(msg)
				fmt.Fprint(conn, "250 ok\r\n")
			case line == "QUIT":
				fmt.Fprint(conn, "221 done\r\n")
				return
			default:
				fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()
	cfg := handoffSMTP{Address: l.Addr().String(), From: "bot@example.org"}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if result := cfg.send(ctx, "ops@example.org", "test", pool); result != handoffAccepted {
		t.Fatal(result)
	}
	msg := <-got
	if !strings.Contains(msg, "To: ops@example.org") || !strings.Contains(msg, "dGVzdA==") {
		t.Fatal(msg)
	}
}

func TestHandoffAdminOverviewAndInvalidLedger(t *testing.T) {
	h, c, _, file, path := handoffFixture(t, "https://example.invalid/SECRET", true)
	c.monitorStatus = func() any { return map[string]any{} }
	c.sweep.alerts = h
	mux := http.NewServeMux()
	registerAutopilot(mux, "admin-test", c.store, c.automation, c.autopilot, nil, true, c)
	for _, token := range []string{"admin-test", "operator", ""} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/autopilot?view=overview", nil)
		req.Header.Set("X-Incident-Token", token)
		mux.ServeHTTP(w, req)
		var response map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || strings.Contains(w.Body.String(), "SECRET") {
			t.Fatal("invalid overview")
		}
		if _, ok := response["handoff"]; ok != (token == "admin-test") {
			t.Fatal("wrong role visibility")
		}
	}
	if err := os.WriteFile(h.path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if status := openHandoff(file, path).status(); status.Mode != "storage_error" {
		t.Fatal(status)
	}
}

func TestHandoffPendingResolutionCancels(t *testing.T) {
	h, c, r, _, _ := handoffFixture(t, "https://example.invalid/SECRET", false)
	now := time.Now().UTC()
	h.process(context.Background(), c, r, now)
	if h.status().Waiting == 0 {
		t.Fatal(h.status())
	}
	for _, i := range c.store.List() {
		if err := c.store.RecordRunbook(i.ID, core.RunbookRun{At: now, Mode: "execute", Runbook: autoRepairRunbookID}); err != nil {
			t.Fatal(err)
		}
		if err := c.store.VerifyService(i.ID, "active", "local test"); err != nil {
			t.Fatal(err)
		}
	}
	h.process(context.Background(), c, r, now.Add(time.Hour))
	if len(h.records) != 0 || h.status().Due != 0 {
		t.Fatal("resolved incident still queued")
	}
}
