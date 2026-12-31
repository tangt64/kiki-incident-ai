package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type channelSettings struct {
	Address      string `json:"address"`
	From         string `json:"from"`
	User         string `json:"user"`
	Password     string `json:"password,omitempty"`
	KeepPassword bool   `json:"has_password,omitempty"`
	Implicit     bool   `json:"implicit_tls"`
	Webhook      string `json:"webhook,omitempty"`
	KeepWebhook  bool   `json:"has_webhook,omitempty"`
	BaseURL      string `json:"base_url"`
}

func (s channelSettings) public() channelSettings {
	s.KeepPassword = s.Password != ""
	s.KeepWebhook = s.Webhook != ""
	s.Password, s.Webhook = "", ""
	return s
}

// Web-managed relays must resolve to public unicast addresses. Check the exact
// dial target as well as literal inputs, without a second DNS lookup or proxy.
func publicRelayIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96"} {
		if netip.MustParsePrefix(block).Contains(a) {
			return false
		}
	}
	return true
}
func relayName(name string) bool {
	if ip, err := netip.ParseAddr(name); err == nil {
		return publicRelayIP(ip)
	}
	name = strings.ToLower(name)
	if len(name) > 253 || !strings.Contains(name, ".") || strings.HasSuffix(name, ".localhost") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
func relayDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !relayName(host) {
		return nil, errors.New("invalid relay")
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if !publicRelayIP(a) {
			continue
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("no reachable public relay")
}
func publicHook(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || !handoffHTTPS(raw, false) || !relayName(u.Hostname()) {
		return false
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		return e == nil && p > 0 && p <= 65535
	}
	return !strings.HasSuffix(u.Host, ":")
}
func (s *channelSettings) merge(old channelSettings) error {
	s.Address = strings.TrimSpace(s.Address)
	s.User = strings.TrimSpace(s.User)
	s.From = strings.TrimSpace(s.From)
	s.Webhook = strings.TrimSpace(s.Webhook)
	s.BaseURL = strings.TrimSpace(s.BaseURL)
	if s.KeepPassword {
		if old.Password == "" || s.Password != "" || s.Address != old.Address || s.User != old.User || s.Implicit != old.Implicit {
			return errors.New("SMTP 서버·계정·보안 방식 변경 시 비밀번호를 다시 입력하세요.")
		}
		s.Password = old.Password
	}
	if s.KeepWebhook {
		if old.Webhook == "" || s.Webhook != "" {
			return errors.New("공통 웹훅을 다시 확인하세요.")
		}
		s.Webhook = old.Webhook
	}
	s.KeepPassword, s.KeepWebhook = false, false
	if s.Webhook != "" && !publicHook(s.Webhook) {
		return errors.New("공통 메신저는 외부 HTTPS 웹훅 주소를 입력하세요.")
	}
	if s.BaseURL != "" && (len(s.BaseURL) > 2048 || !handoffHTTPS(s.BaseURL, true)) {
		return errors.New("관리 화면은 쿼리 없는 HTTPS 주소를 입력하세요.")
	}
	if s.Address != "" || s.From != "" || s.User != "" || s.Password != "" {
		host, port, err := net.SplitHostPort(s.Address)
		n, e := strconv.Atoi(port)
		if err != nil || !relayName(host) || e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return errors.New("SMTP 외부 호스트와 포트를 확인하세요. 예시 smtp.example.org:587")
		}
		if !handoffAddress(s.From) || len(s.From) > 254 {
			return errors.New("SMTP 발신 이메일을 확인하세요.")
		}
		if (s.User == "") != (s.Password == "") || len(s.User) > 320 || len(s.Password) > 2048 || strings.ContainsAny(s.User+s.Password, "\x00\r\n") {
			return errors.New("SMTP 계정과 비밀번호를 함께 입력하거나 모두 비우세요.")
		}
	}
	return nil
}

func (r assignmentRule) resolved(shared string) (assignmentRule, error) {
	r.Steps = append([]assignment(nil), r.Steps...)
	for j, a := range r.Steps {
		if a.Shared {
			if shared == "" || a.Webhook != "" || a.Keep {
				return r, errors.New("공통 웹훅을 먼저 저장하고 개별 웹훅을 해제하세요.")
			}
			r.Steps[j].Webhook = shared
		}
	}
	return r, nil
}
func (p assignmentPolicy) ready(hosts map[string]bool, people map[string]string) error {
	if len(p.Rules) == 0 {
		return errors.New("담당자 규칙을 먼저 저장하세요.")
	}
	for idx, r := range p.Rules {
		resolved, err := r.resolved(p.Channels.Webhook)
		if err == nil {
			err = validateRule(&resolved, assignmentRule{}, hosts, people)
		}
		if err != nil {
			return fmt.Errorf("%d번 규칙 · %w", idx+1, err)
		}
		for _, a := range resolved.Steps {
			if a.Email != "" && p.Channels.Address == "" {
				return errors.New("이메일 수신자가 있습니다. SMTP 설정을 먼저 저장하세요.")
			}
			if a.Webhook != "" && !publicHook(a.Webhook) {
				return errors.New("메신저 수신처는 외부 HTTPS 웹훅이어야 합니다.")
			}
		}
	}
	return nil
}

func (p assignmentPolicy) config() handoffConfig {
	s := p.Channels
	cfg := handoffConfig{Send: p.Enabled, BaseURL: s.BaseURL, SMTP: handoffSMTP{Address: s.Address, From: s.From, User: s.User, Password: s.Password, Implicit: s.Implicit, web: true}}
	for _, r := range p.Rules {
		v, err := r.resolved(s.Webhook)
		if err == nil {
			cfg.Routes = append(cfg.Routes, v.route())
		}
	}
	return cfg
}
func editorTransport() *http.Transport {
	return &http.Transport{DialContext: relayDial, DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second}
}
