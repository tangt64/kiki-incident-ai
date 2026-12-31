package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const probeTitle = "[KIKI] 알림 발송 테스트"
const probeBody = probeTitle + "\n관리자가 요청한 테스트 메시지입니다. 실제 장애가 아니며 조치가 필요하지 않습니다."

type relayDialFunc func(context.Context, string, string) (net.Conn, error)
type channelProber struct {
	dial  relayDialFunc
	roots *x509.CertPool
	next  map[string]time.Time
}
type channelProbe struct {
	Revision string `json:"revision"`
	Action   string `json:"action"`
	Channel  string `json:"channel"`
	Email    string `json:"email"`
	Rule     string `json:"rule"`
	Step     int    `json:"step"`
	Confirm  bool   `json:"confirm"`
}

func (q channelProbe) target(p assignmentPolicy) (string, bool) {
	if q.Channel == "email" {
		if p.Channels.Address == "" || q.Rule != "" || q.Step != 0 {
			return "", false
		}
		if q.Action == "connect" {
			return "", true
		}
		return q.Email, len(q.Email) <= 254 && handoffAddress(q.Email)
	}
	if q.Channel != "webhook" || q.Email != "" {
		return "", false
	}
	if q.Rule == "" {
		return p.Channels.Webhook, q.Step == 0 && publicHook(p.Channels.Webhook)
	}
	for _, rule := range p.Rules {
		if rule.ID == q.Rule && q.Step >= 0 && q.Step < len(rule.Steps) {
			a := rule.Steps[q.Step]
			return a.Webhook, !a.Shared && publicHook(a.Webhook)
		}
	}
	return "", false
}

func (b *channelProber) run(ctx context.Context, q channelProbe, cfg handoffConfig, target string) string {
	dial := b.dial
	if dial == nil {
		dial = relayDial
	}
	if q.Channel == "email" {
		return cfg.SMTP.transaction(ctx, target, probeBody, b.roots, dial, q.Action)
	}
	if q.Action == "connect" {
		// A webhook has no generic read-only validation method. Never issue an HTTP request here.
		u, err := url.Parse(target)
		if err != nil {
			return handoffFailed
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		conn, err := dial(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
		if err != nil {
			return handoffFailed
		}
		defer conn.Close()
		t := tls.Client(conn, &tls.Config{RootCAs: b.roots, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if t.HandshakeContext(ctx) != nil {
			return handoffFailed
		}
		return handoffAccepted
	}
	tr := editorTransport()
	tr.DialContext = dial
	tr.TLSClientConfig = &tls.Config{RootCAs: b.roots, MinVersion: tls.VersionTLS12}
	h := handoffService{transport: tr}
	return h.deliver(ctx, handoffDestination{"webhook", target}, probeBody)
}

func (e *handoffEditor) testChannel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if museumActor(r).Role != "admin" {
		http.Error(w, "관리자 전용", 403)
		return
	}
	var q channelProbe
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || (q.Action != "preview" && q.Action != "connect" && q.Action != "send") {
		http.Error(w, "테스트 요청을 확인하세요.", 400)
		return
	}
	q.Email = strings.TrimSpace(q.Email)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.problem != "" || q.Revision != e.current.Revision {
		http.Error(w, "저장된 채널 설정을 다시 확인하세요.", 409)
		return
	}
	if q.Channel != "email" && q.Channel != "webhook" {
		http.Error(w, "채널을 선택하세요.", 400)
		return
	}
	if q.Action == "preview" {
		_, ready := q.target(e.current)
		respond(w, 200, map[string]any{"action": "preview", "message": probeBody, "ready": ready, "sent": 0})
		return
	}
	if q.Action == "send" && (!q.Confirm || !e.current.Enabled || e.service.status().Mode != "on") {
		http.Error(w, "실제 발송이 켜진 상태에서 테스트 발송을 별도로 확인하세요.", 409)
		return
	}
	target, ok := q.target(e.current)
	if !ok {
		http.Error(w, "저장된 채널과 테스트 수신처를 확인하세요.", 400)
		return
	}
	b := &e.probes
	if b.next == nil {
		b.next = map[string]time.Time{}
	}
	key := q.Channel + "/" + q.Action
	if time.Now().Before(b.next[key]) {
		http.Error(w, "연속 테스트를 제한합니다. 잠시 후 다시 시도하세요.", 429)
		return
	}
	delay := 5 * time.Second
	if q.Action == "send" {
		delay = 30 * time.Second
	}
	b.next[key] = time.Now().Add(delay)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// Serialize the one-off request with configuration changes. Never enqueue or retry.
	result := b.run(ctx, q, e.current.config(), target)
	if result != handoffAccepted {
		if result == handoffUnknown && q.Action == "send" {
			http.Error(w, "채널 접수 여부를 확인할 수 없습니다. 재시도 전 수신함을 확인하세요.", 502)
			return
		}
		if q.Channel == "email" {
			http.Error(w, "SMTP 연결·TLS·인증 또는 수신처를 확인하세요.", 502)
			return
		}
		http.Error(w, "메신저 서버 연결·인증서 또는 웹훅을 확인하세요.", 502)
		return
	}
	sent, msg := 0, "HTTPS 연결 및 인증서 확인 완료 · 웹훅 수신 여부는 확인하지 않았습니다."
	if q.Channel == "email" {
		msg = "SMTP 보안 연결 및 응답 확인 완료"
		if e.current.Channels.User != "" {
			msg += " · 인증 통과"
		}
	}
	if q.Action == "send" {
		sent = 1
		msg = "채널에서 테스트 메시지 1건을 접수했습니다. 실제 도착 여부는 수신처에서 확인하세요."
	}
	respond(w, 200, map[string]any{"action": q.Action, "message": msg, "sent": sent})
}
