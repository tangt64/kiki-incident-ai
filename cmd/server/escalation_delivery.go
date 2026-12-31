package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type handoffSMTP struct {
	Address  string `json:"address"`
	From     string `json:"from"`
	User     string `json:"user"`
	Password string `json:"password"`
	Implicit bool   `json:"implicit_tls,omitempty"`
	web      bool
}
type handoffLevel struct {
	Email   string `json:"email"`
	Webhook string `json:"webhook"`
	After   int    `json:"after_minutes"`
}
type handoffRoute struct {
	Wait       int           `json:"-"`
	Secondary  *handoffLevel `json:"secondary,omitempty"`
	Lead       *handoffLevel `json:"lead,omitempty"`
	Responders []string      `json:"responder_ids,omitempty"`
	Host       string        `json:"host"`
	Unit       string        `json:"unit"`
	Email      string        `json:"email"`
	Webhook    string        `json:"webhook"`
}
type handoffConfig struct {
	Send        bool           `json:"send"`
	BaseURL     string         `json:"base_url"`
	WaitMinutes int            `json:"wait_minutes"`
	SMTP        handoffSMTP    `json:"smtp"`
	Routes      []handoffRoute `json:"routes"`
}

func handoffHTTPS(raw string, base bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && (!base || u.RawQuery == "") && !strings.ContainsAny(raw, " \r\n\t<>")
}
func handoffAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && !strings.ContainsAny(s, "\r\n<> ")
}
func readHandoffConfig(path string) (handoffConfig, bool) {
	var cfg handoffConfig
	if !filepath.IsAbs(path) {
		return cfg, false
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return cfg, false
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	cfg.WaitMinutes = 10
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || len(cfg.Routes) == 0 || cfg.WaitMinutes < 1 || cfg.WaitMinutes > 1440 || cfg.BaseURL != "" && !handoffHTTPS(cfg.BaseURL, true) {
		return cfg, false
	}
	seen := map[[2]string]bool{}
	for _, r := range cfg.Routes {
		key := [2]string{r.Host, r.Unit}
		if seen[key] || r.Lead != nil && r.Secondary == nil {
			return cfg, false
		}
		seen[key] = true
		destinations := map[string]bool{}
		for level, d := range r.levels() {
			if level > 0 && (d.After < 1 || d.After > 1440) || d.Email == "" && d.Webhook == "" || d.Webhook != "" && !handoffHTTPS(d.Webhook, false) {
				return cfg, false
			}
			for _, v := range []string{strings.ToLower(d.Email), d.Webhook} {
				if v == "" {
					continue
				}
				if destinations[v] {
					return cfg, false
				}
				destinations[v] = true
			}
			if d.Email != "" {
				s := cfg.SMTP
				host, port, err := net.SplitHostPort(s.Address)
				n, e := strconv.Atoi(port)
				if err != nil || host == "" || e != nil || n < 1 || n > 65535 || !handoffAddress(d.Email) || !handoffAddress(s.From) || (s.User == "") != (s.Password == "") {
					return cfg, false
				}
			}
		}
	}
	return cfg, true
}

// Exact host+unit > host > unit > explicitly configured fallback.
func (cfg handoffConfig) route(host, unit string) handoffRoute {
	best := -1
	var result handoffRoute
	for _, r := range cfg.Routes {
		if r.Host != "" && r.Host != host || r.Unit != "" && r.Unit != unit {
			continue
		}
		rank := 0
		if r.Host != "" {
			rank += 2
		}
		if r.Unit != "" {
			rank++
		}
		if rank > best {
			best = rank
			result = r
		}
	}
	return result
}

const (
	handoffAccepted = "accepted"
	handoffRetry    = "retry"
	handoffUnknown  = "unknown"
	handoffFailed   = "failed"
)

type handoffDestination struct{ channel, address string }

func (h *handoffService) deliver(ctx context.Context, d handoffDestination, body string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if d.channel == "email" {
		return h.cfg.SMTP.send(ctx, d.address, body, nil)
	}
	payload, _ := json.Marshal(map[string]string{"text": body})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.address, bytes.NewReader(payload))
	if err != nil {
		return handoffFailed
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	client := http.Client{Transport: h.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		if u, ok := err.(*url.Error); ok {
			if op, ok := u.Err.(*net.OpError); ok && op.Op == "dial" {
				return handoffRetry
			}
		}
		return handoffUnknown
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return handoffAccepted
	}
	if res.StatusCode == 429 {
		return handoffRetry
	}
	if res.StatusCode >= 500 {
		return handoffUnknown
	}
	return handoffFailed
}

func smtpHandoffResult(err error, uncertain bool) string {
	if e, ok := err.(*textproto.Error); ok {
		if e.Code >= 500 {
			return handoffFailed
		}
		return handoffRetry
	}
	if uncertain {
		return handoffUnknown
	}
	return handoffRetry
}

func (s handoffSMTP) send(ctx context.Context, to, body string, roots *x509.CertPool) string {
	dial := (&net.Dialer{}).DialContext
	if s.web {
		dial = relayDial
	}
	return s.transaction(ctx, to, body, roots, dial, "")
}

func (s handoffSMTP) transaction(ctx context.Context, to, body string, roots *x509.CertPool, dial relayDialFunc, probe string) string {
	host, _, _ := net.SplitHostPort(s.Address)
	conn, err := dial(ctx, "tcp", s.Address)
	if err != nil {
		return handoffRetry
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return handoffRetry
	}
	raw := conn
	tlsCfg := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	if s.Implicit {
		conn = tls.Client(conn, tlsCfg)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return smtpHandoffResult(err, false)
	}
	defer client.Close()
	if !s.Implicit {
		err = client.StartTLS(tlsCfg)
	}
	if err != nil {
		return smtpHandoffResult(err, false)
	}
	if s.User != "" {
		if err = client.Auth(smtp.PlainAuth("", s.User, s.Password, host)); err != nil {
			return smtpHandoffResult(err, false)
		}
	}
	if probe == "connect" {
		if err = client.Noop(); err != nil {
			return smtpHandoffResult(err, false)
		}
		client.Quit()
		return handoffAccepted
	}
	if err = client.Mail(s.From); err != nil {
		return smtpHandoffResult(err, false)
	}
	if err = client.Rcpt(to); err != nil {
		return smtpHandoffResult(err, false)
	}
	w, err := client.Data()
	if err != nil {
		return smtpHandoffResult(err, false)
	}
	title := "[KIKI] 자동 복구 미완료 · 담당자 확인 요청"
	if probe == "send" {
		title = probeTitle
	}
	subject := mime.BEncoding.Encode("UTF-8", title)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", s.From, to, subject, time.Now().Format(time.RFC1123Z))
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		msg += encoded[:n] + "\r\n"
		encoded = encoded[n:]
	}
	if _, err = io.WriteString(w, msg); err != nil {
		return handoffRetry
	}
	if err = w.Close(); err != nil {
		return smtpHandoffResult(err, true)
	}
	client.Quit()
	return handoffAccepted
}
