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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHandoffChannelProbe(t *testing.T) {
	var dialed, posts, messages, auth atomic.Int32
	mock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		var v map[string]string
		if r.Method != "POST" || r.URL.Path != "/SECRET" || json.NewDecoder(r.Body).Decode(&v) != nil || v["text"] != probeBody {
			t.Error("wrong webhook message")
		}
		w.WriteHeader(200)
	}))
	defer mock.Close()
	roots := x509.NewCertPool()
	roots.AddCert(mock.Certificate())
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Add(1)
		if addr == "example.com:443" {
			return (&net.Dialer{}).DialContext(ctx, network, mock.Listener.Addr().String())
		}
		if addr != "example.com:465" && addr != "example.com:587" {
			return nil, fmt.Errorf("unexpected target")
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.SetDeadline(time.Now().Add(5 * time.Second))
			tlsCfg := &tls.Config{Certificates: mock.TLS.Certificates}
			encrypted := addr == "example.com:465"
			if encrypted {
				b = tls.Server(b, tlsCfg)
			}
			rd := textproto.NewReader(bufio.NewReader(b))
			fmt.Fprint(b, "220 localhost ready\r\n")
			for {
				line, err := rd.ReadLine()
				if err != nil {
					return
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					fmt.Fprint(b, "250-localhost\r\n250-AUTH PLAIN\r\n250 STARTTLS\r\n")
				case line == "STARTTLS":
					fmt.Fprint(b, "220 begin\r\n")
					b = tls.Server(b, tlsCfg)
					rd = textproto.NewReader(bufio.NewReader(b))
					encrypted = true
				case !encrypted:
					t.Error("plaintext attempt")
					return
				case strings.HasPrefix(line, "AUTH PLAIN"):
					auth.Add(1)
					fmt.Fprint(b, "235 OK\r\n")
				case line == "DATA":
					fmt.Fprint(b, "354 data\r\n")
					v, _ := rd.ReadDotBytes()
					if !strings.Contains(string(v), "To: qa@example.invalid") {
						t.Error("wrong recipient")
					}
					messages.Add(1)
					fmt.Fprint(b, "250 ok\r\n")
				case line == "QUIT":
					fmt.Fprint(b, "221 end\r\n")
					return
				default:
					fmt.Fprint(b, "250 OK\r\n")
				}
			}
		}()
		return a, nil
	}
	h := &handoffService{}
	e := &handoffEditor{service: h, current: assignmentPolicy{Revision: "rev", Channels: channelSettings{Address: "example.com:465", Implicit: true, From: "ops@example.invalid", User: "qa", Password: "SECRET", Webhook: "https://example.com/SECRET"}}, probes: channelProber{dial: dial, roots: roots}}
	run := func(role string, q channelProbe, code int) {
		t.Helper()
		raw, _ := json.Marshal(q)
		r := httptest.NewRequest("POST", "/api/settings/handoff/test", strings.NewReader(string(raw)))
		w := httptest.NewRecorder()
		e.testChannel(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role})))
		if w.Code != code || strings.Contains(w.Body.String(), "SECRET") {
			t.Fatalf("unexpected code %d, want %d or secret exposure", w.Code, code)
		}
	}
	q := channelProbe{Action: "preview", Channel: "webhook", Revision: "rev"}
	run("operator", q, 403)
	run("admin", q, 200)
	q.Action = "send"
	q.Confirm = true
	run("admin", q, 409)
	if dialed.Load() != 0 {
		t.Fatal("contacted relay in preview or off")
	}
	q.Action = "connect"
	run("admin", q, 200)
	q.Channel = "email"
	run("admin", q, 200)
	if posts.Load() != 0 || messages.Load() != 0 || auth.Load() != 1 {
		t.Fatal("connect did not isolate transmission")
	}
	e.current.Enabled = true
	h.setStatus(handoffStatus{Mode: "on"})
	q.Action = "send"
	q.Confirm = false
	q.Email = "qa@example.invalid"
	run("admin", q, 409)
	e.current.Channels.Implicit = false
	e.current.Channels.Address = "example.com:587"
	q.Confirm = true
	run("admin", q, 200)
	run("admin", q, 429)
	q.Channel = "webhook"
	q.Email = ""
	q.Revision = "stale"
	run("admin", q, 409)
	q.Revision = "rev"
	run("admin", q, 200)
	run("admin", q, 429)
	if posts.Load() != 1 || messages.Load() != 1 || auth.Load() != 2 || dialed.Load() != 4 {
		t.Fatalf("mock delivery counts %d %d %d %d", posts.Load(), messages.Load(), auth.Load(), dialed.Load())
	}
}
