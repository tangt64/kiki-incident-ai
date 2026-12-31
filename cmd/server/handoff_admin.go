package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"kiki-incident-ai/internal/core"
)

// The encrypted web policy is independent of the environment-managed configuration and ledger.
const handoffPurpose = "\x00kiki/admin-handoff/v1"

type assignment struct {
	Shared  bool   `json:"shared,omitempty"`
	Name    string `json:"name"`
	User    string `json:"user"`
	Email   string `json:"email"`
	Webhook string `json:"webhook,omitempty"`
	Keep    bool   `json:"has_webhook,omitempty"`
	Minutes int    `json:"minutes"`
}
type assignmentRule struct {
	ID    string       `json:"id"`
	Host  string       `json:"host"`
	Unit  string       `json:"unit"`
	Steps []assignment `json:"steps"`
}
type assignmentPolicy struct {
	Enabled  bool             `json:"enabled"`
	Channels channelSettings  `json:"channels"`
	Revision string           `json:"revision"`
	Rules    []assignmentRule `json:"rules"`
}
type handoffEditor struct {
	probes  channelProber
	mu      sync.Mutex
	path    string
	current assignmentPolicy
	service *handoffService
	users   *userRegistry
	store   *core.Store
	problem string
}

func (a assignmentRule) route() handoffRoute {
	r := handoffRoute{Host: a.Host, Unit: a.Unit}
	for j, v := range a.Steps {
		if v.User != "" {
			r.Responders = append(r.Responders, v.User)
		}
		d := &handoffLevel{Email: v.Email, Webhook: v.Webhook, After: v.Minutes}
		switch j {
		case 0:
			r.Email = v.Email
			r.Webhook = v.Webhook
			r.Wait = v.Minutes
		case 1:
			r.Secondary = d
		case 2:
			r.Lead = d
		}
	}
	return r
}

func (e *handoffEditor) apply(p assignmentPolicy, persist bool) error {
	h := e.service
	if !p.Enabled {
		h.stopping.Store(true)
		defer h.stopping.Store(false)
	}
	h.work.Lock()
	defer h.work.Unlock()
	records := map[string]handoffRecord{}
	if p.Enabled {
		raw, err := os.ReadFile(h.path)
		if errors.Is(err, os.ErrNotExist) && persist {
			if writeMuseumJSON(h.path, records) != nil {
				return errors.New("전송 이력을 생성할 수 없습니다.")
			}
		} else if err != nil || json.Unmarshal(raw, &records) != nil || records == nil {
			return errors.New("전송 이력을 읽을 수 없어 발송을 중지했습니다.")
		}
	}
	if persist {
		raw, err := json.Marshal(p)
		if err != nil {
			return errors.New("설정 형식 오류")
		}
		sealed, err := encryptStoredSecret(handoffPurpose, string(raw))
		if err != nil || writeMuseumJSON(e.path, sealed) != nil {
			return errors.New("저장 실패 · 서버의 암호화 키와 데이터 경로를 확인하세요.")
		}
	}
	e.current = p
	h.cfg = p.config()
	h.revision = p.Revision
	h.records = records
	v := h.initial()
	if len(p.Rules) == 0 {
		v.Mode = "off"
	}
	h.setStatus(v)
	return nil
}

func registerHandoffEditor(mux *http.ServeMux, c *conversationCoordinator, users *userRegistry, path string) *handoffEditor {
	e := &handoffEditor{path: path + ".handoff-preview.enc", users: users, store: c.store}
	if c.sweep.alerts != nil {
		e.problem = "서버 파일로 관리 중입니다. 기존 발송 설정은 웹에서 변경할 수 없습니다."
	} else {
		e.service = &handoffService{rounds: make(chan handoffRound, 1), path: path + ".handoff-web.json", transport: editorTransport()}
		c.sweep.alerts = e.service
		e.apply(assignmentPolicy{}, false)
		raw, err := os.ReadFile(e.path)
		if err == nil {
			var sealed string
			var p assignmentPolicy
			if json.Unmarshal(raw, &sealed) == nil {
				if plain, err := decryptStoredSecret(handoffPurpose, sealed); err == nil && json.Unmarshal(plain, &p) == nil && p.Revision != "" {
					if err := e.apply(p, false); err != nil {
						e.current = p
						e.service.setStatus(handoffStatus{Mode: "storage_error"})
					}
				} else {
					e.problem = "알림 설정 복호화 실패 · 저장 파일과 키를 확인하세요."
				}
			} else {
				e.problem = "알림 설정 파일을 확인하세요."
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			e.problem = "알림 설정 파일을 읽을 수 없습니다."
		}
	}
	for _, pattern := range []string{"GET /api/settings/handoff", "PUT /api/settings/handoff", "POST /api/settings/handoff/preview", "DELETE /api/settings/handoff"} {
		mux.HandleFunc(pattern, e.handle)
	}
	mux.HandleFunc("POST /api/settings/handoff/test", e.testChannel)
	return e
}

func (e *handoffEditor) options() (map[string]bool, map[string]string) {
	hosts := map[string]bool{}
	for _, n := range e.store.Nodes() {
		if n.Registered {
			hosts[n.Host] = true
		}
	}
	people := map[string]string{}
	e.users.mu.Lock()
	defer e.users.mu.Unlock()
	for _, u := range e.users.data.Users {
		if !u.Disabled {
			people[u.ID] = u.Name
		}
	}
	return hosts, people
}
func redactedRule(r assignmentRule) assignmentRule {
	r.Steps = append([]assignment(nil), r.Steps...)
	for j := range r.Steps {
		d := &r.Steps[j]
		d.Keep = d.Webhook != ""
		d.Webhook = ""
	}
	return r
}

func validateRule(rule *assignmentRule, old assignmentRule, hosts map[string]bool, people map[string]string) error {
	rule.Host = strings.TrimSpace(rule.Host)
	rule.Unit = strings.TrimSpace(rule.Unit)
	if rule.Host != "" && !hosts[rule.Host] {
		return errors.New("등록된 서버를 선택하세요.")
	}
	if rule.Unit != "" && (!handoffField.MatchString(rule.Unit) || strings.HasPrefix(rule.Unit, "-")) {
		return errors.New("서비스명을 확인하세요. 전체 서비스는 비워 두세요.")
	}
	if len(rule.Steps) < 1 || len(rule.Steps) > 3 {
		return errors.New("1차부터 팀장까지 순서대로 설정하세요.")
	}
	seen := map[string]bool{}
	for j := range rule.Steps {
		a := &rule.Steps[j]
		a.Name = strings.TrimSpace(a.Name)
		a.Email = strings.TrimSpace(a.Email)
		a.Webhook = strings.TrimSpace(a.Webhook)
		if a.User != "" {
			name, ok := people[a.User]
			if !ok {
				return fmt.Errorf("%s 계정이 비활성 상태이거나 존재하지 않습니다.", escalationNames[j])
			}
			a.Name = name
		}
		if a.Name == "" || utf8.RuneCountInString(a.Name) > 80 || strings.IndexFunc(a.Name, unicode.IsControl) >= 0 {
			return fmt.Errorf("%s 이름 또는 계정을 지정하세요.", escalationNames[j])
		}
		if a.Minutes < 1 || a.Minutes > 1440 {
			return fmt.Errorf("%s 시간은 1~1440분으로 설정하세요.", escalationNames[j])
		}
		if a.Keep {
			if a.Webhook != "" || len(old.Steps) <= j || old.Steps[j].Webhook == "" {
				return errors.New("저장된 웹훅 상태가 변경되었습니다. 다시 확인하세요.")
			}
			a.Webhook = old.Steps[j].Webhook
			a.Keep = false
		}
		if a.Email == "" && a.Webhook == "" {
			return fmt.Errorf("%s 이메일 또는 메신저 웹훅을 지정하세요.", escalationNames[j])
		}
		if a.Email != "" && (len(a.Email) > 254 || !handoffAddress(a.Email)) {
			return fmt.Errorf("%s 이메일 형식을 확인하세요.", escalationNames[j])
		}
		if a.Webhook != "" && (len(a.Webhook) > 2048 || !handoffHTTPS(a.Webhook, false)) {
			return fmt.Errorf("%s 메신저는 HTTPS 웹훅 주소를 사용하세요.", escalationNames[j])
		}
		for _, key := range []string{a.User, strings.ToLower(a.Email), a.Webhook} {
			if key == "" {
				continue
			}
			if seen[key] {
				return errors.New("단계마다 서로 다른 담당 계정과 수신처를 지정하세요.")
			}
			seen[key] = true
		}
	}
	return nil
}

func (e *handoffEditor) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if museumActor(r).Role != "admin" {
		http.Error(w, "관리자 전용", 403)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.problem != "" {
		http.Error(w, e.problem, 409)
		return
	}
	hosts, people := e.options()
	list := func() {
		out := []assignmentRule{}
		for _, rule := range e.current.Rules {
			out = append(out, redactedRule(rule))
		}
		mode := "preview"
		if e.current.Enabled {
			mode = e.service.status().Mode
		}
		respond(w, 200, map[string]any{"mode": mode, "enabled": e.current.Enabled, "channels": e.current.Channels.public(), "revision": e.current.Revision, "rules": out, "hosts": hosts, "users": people})
	}
	if r.Method == "GET" {
		list()
		return
	}
	var in struct {
		Channels *channelSettings `json:"channels"`
		Enable   *bool            `json:"enable"`
		Confirm  bool             `json:"confirm"`
		Revision string           `json:"revision"`
		Rule     assignmentRule   `json:"rule"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "알림 설정 요청을 확인하세요.", 400)
		return
	}
	if e.current.Revision != in.Revision {
		http.Error(w, "다른 관리자가 설정을 변경했습니다. 목록을 다시 불러오세요.", 409)
		return
	}
	p := e.current
	p.Revision = secretString()
	save := func() {
		if err := e.apply(p, true); err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		list()
	}
	if in.Enable != nil || in.Channels != nil {
		if in.Rule.ID != "" || in.Rule.Host != "" || in.Rule.Unit != "" || in.Rule.Steps != nil || r.Method == "DELETE" || in.Enable != nil && in.Channels != nil {
			http.Error(w, "채널 설정과 발송 전환은 따로 요청하세요.", 400)
			return
		}
		if in.Enable != nil {
			if r.Method != "PUT" || *in.Enable && (!in.Confirm || p.Enabled) {
				http.Error(w, "실제 발송 전환을 별도로 확인하세요.", 400)
				return
			}
			if *in.Enable {
				if err := p.ready(hosts, people); err != nil {
					http.Error(w, err.Error(), 400)
					return
				}
			}
			p.Enabled = *in.Enable
			save()
			return
		}
		if err := in.Channels.merge(p.Channels); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		p.Channels = *in.Channels
		for _, rule := range p.Rules {
			if _, err := rule.resolved(p.Channels.Webhook); err != nil {
				http.Error(w, "공통 웹훅을 사용하는 담당자 규칙이 있습니다.", 409)
				return
			}
		}
		if r.Method == "POST" {
			issue := ""
			if err := p.ready(hosts, people); err != nil {
				issue = err.Error()
			}
			respond(w, 200, map[string]any{"mode": "preview", "sent": 0, "channels": p.Channels.public(), "issue": issue, "rules": len(p.Rules)})
			return
		}
		if p.Enabled {
			http.Error(w, "실제 발송을 끈 후 채널을 변경하세요.", 409)
			return
		}
		save()
		return
	}
	if p.Enabled && r.Method != "POST" {
		http.Error(w, "실제 발송을 끈 후 담당자를 변경하세요.", 409)
		return
	}
	idx := -1
	var old assignmentRule
	for j, v := range e.current.Rules {
		if v.ID == in.Rule.ID {
			idx = j
			old = v
			break
		}
	}
	if in.Rule.ID != "" && idx < 0 {
		http.Error(w, "규칙을 찾을 수 없습니다.", 404)
		return
	}
	p.Rules = append([]assignmentRule(nil), e.current.Rules...)
	if r.Method == "DELETE" {
		if idx < 0 {
			http.Error(w, "삭제할 규칙을 선택하세요.", 400)
			return
		}
		p.Rules = append(p.Rules[:idx], p.Rules[idx+1:]...)
	} else {
		resolved, err := in.Rule.resolved(p.Channels.Webhook)
		if err == nil {
			err = validateRule(&resolved, old, hosts, people)
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		in.Rule = resolved
		in.Rule.Steps = append([]assignment(nil), resolved.Steps...)
		for j, a := range in.Rule.Steps {
			if a.Shared {
				in.Rule.Steps[j].Webhook = ""
			}
		}
		for j, v := range p.Rules {
			if j != idx && v.Host == in.Rule.Host && v.Unit == in.Rule.Unit {
				http.Error(w, "동일한 서버·서비스 규칙이 이미 있습니다. 기존 규칙을 수정하세요.", 409)
				return
			}
		}
		if r.Method == "POST" {
			rule := in.Rule
			route := resolved.route()
			respond(w, 200, map[string]any{"mode": "preview", "sent": 0, "rule": redactedRule(rule), "unanswered": escalationTimeline(route, 0), "acknowledged": escalationTimeline(route, min(2, len(rule.Steps)))})
			return
		}
		if idx < 0 {
			if len(p.Rules) >= 500 {
				http.Error(w, "규칙은 최대 500개까지 등록할 수 있습니다.", 400)
				return
			}
			in.Rule.ID = secretString()
			p.Rules = append(p.Rules, in.Rule)
		} else {
			p.Rules[idx] = in.Rule
		}
	}
	save()
}
