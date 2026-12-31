package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"kiki-incident-ai/internal/adminmail"
)

var escalationNames = [...]string{"1차 담당자", "2차 담당자", "팀장"}

type handoffBatch struct {
	dest  handoffDestination
	level int
}

func (r handoffRoute) levels() []handoffLevel {
	levels := []handoffLevel{{Email: r.Email, Webhook: r.Webhook}}
	for j, d := range []*handoffLevel{r.Secondary, r.Lead} {
		if d == nil {
			break
		}
		next := *d
		if next.After == 0 {
			next.After = []int{15, 30}[j]
		}
		levels = append(levels, next)
	}
	return levels
}
func (l handoffLevel) destinations() []handoffDestination {
	var out []handoffDestination
	if l.Email != "" {
		out = append(out, handoffDestination{"email", l.Email})
	}
	if l.Webhook != "" {
		out = append(out, handoffDestination{"webhook", l.Webhook})
	}
	return out
}
func (r handoffRoute) canRespond(actor issuedToken) bool {
	return actor.Role == "admin" || actor.Role == "operator" && actor.ID != "" && slices.Contains(r.Responders, actor.ID)
}

type escalationCase struct {
	id, node, host, unit string
	route                handoffRoute
}

func (ec escalationCase) deliveryKey(d handoffDestination) string {
	return adminmail.ID("handoff", ec.id, ec.node, d.channel, d.address)
}
func (ec escalationCase) ackKey() string { return adminmail.ID("handoff-ack", ec.id, ec.node) }

type escalationView struct {
	ID             string     `json:"id"`
	Host           string     `json:"host"`
	Unit           string     `json:"unit"`
	Level          int        `json:"level"`
	Name           string     `json:"name"`
	Received       *time.Time `json:"received,omitempty"`
	Next           *time.Time `json:"next,omitempty"`
	NextName       string     `json:"next_name,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
}

// Count from the first accepted channel at each level, never from incident age.
// Do not jump over an undelivered level after downtime.
func (h *handoffService) stage(ec escalationCase, now time.Time, live map[string]bool) escalationView {
	v := escalationView{ID: ec.id, Host: ec.host, Unit: ec.unit}
	lookup := func(k string) handoffRecord {
		rec, exists := h.records[k]
		if exists && live != nil {
			live[k] = true
			if rec.State == handoffAccepted && rec.Received.IsZero() {
				rec.Received = rec.Last
			}
			rec.Last = now
			h.records[k] = rec
		}
		return rec
	}
	ack := lookup(ec.ackKey())
	if ack.State == "acknowledged" {
		v.AcknowledgedBy = ack.Actor
		v.AcknowledgedAt = &ack.Since
		now = ack.Since
	}
	levels := ec.route.levels()
	for idx, l := range levels {
		v.Level = idx
		v.Name = escalationNames[idx]
		v.Received = nil
		for _, dest := range l.destinations() {
			rec := lookup(ec.deliveryKey(dest))
			if rec.State != handoffAccepted && rec.State != "simulated" {
				continue
			}
			at := rec.Received
			if at.IsZero() {
				at = rec.Last
			}
			if v.Received == nil || at.Before(*v.Received) {
				v.Received = &at
			}
		}
		if v.Received == nil || idx+1 == len(levels) || ack.State == "acknowledged" && idx == ack.Step {
			break
		}
		deadline := v.Received.Add(time.Duration(levels[idx+1].After) * time.Minute)
		if now.Before(deadline) && ack.State != "acknowledged" {
			v.Next = &deadline
			v.NextName = escalationNames[idx+1]
			break
		}
	}
	return v
}

func (h *handoffService) forActor(actor issuedToken) handoffStatus {
	if actor.Role == "admin" || h == nil {
		return h.status()
	}
	h.work.Lock()
	defer h.work.Unlock()
	status := h.status()
	out := handoffStatus{Mode: status.Mode}
	for _, v := range status.Items {
		if h.cfg.route(v.Host, v.Unit).canRespond(actor) {
			out.Items = append(out.Items, v)
		}
	}
	return out
}

func (h *handoffService) acknowledge(c *conversationCoordinator, actor issuedToken, id string, now time.Time) int {
	if h == nil || !h.work.TryLock() {
		return http.StatusConflict
	}
	defer h.work.Unlock()
	status := h.status()
	if status.Mode != "on" && status.Mode != "preview" {
		return http.StatusConflict
	}
	i, ok := c.store.Get(id)
	if !ok || i.Status == "resolved" {
		return http.StatusConflict
	}
	route := h.cfg.route(i.Host, i.Unit)
	if !route.canRespond(actor) {
		return http.StatusForbidden
	}
	ec := escalationCase{id: id, node: i.NodeID, host: i.Host, unit: i.Unit, route: route}
	status.Items = slices.Clone(status.Items)
	for j, item := range status.Items {
		if item.ID != id || item.Host != i.Host || item.Unit != i.Unit || item.Received == nil {
			continue
		}
		if item.AcknowledgedBy != "" {
			return http.StatusOK
		}
		if h.stage(ec, *item.Received, nil).Received == nil {
			return http.StatusConflict
		}
		h.records[ec.ackKey()] = handoffRecord{State: "acknowledged", Step: item.Level, Actor: actor.ID, Since: now, Last: now}
		if !h.save() {
			delete(h.records, ec.ackKey())
			return http.StatusServiceUnavailable
		}
		item.AcknowledgedBy = actor.ID
		item.AcknowledgedAt = &now
		item.Next = nil
		item.NextName = ""
		status.Items[j] = item
		h.setStatus(status)
		return http.StatusOK
	}
	return http.StatusConflict
}

// The sample has an isolated ledger, synthetic identifiers and no delivery client.
// It also works with notifications disabled and never modifies real incidents.
func escalationSample(ack int) []escalationView {
	return escalationTimeline(handoffRoute{Host: "app-01", Unit: "api.service", Email: "primary@example.invalid", Secondary: &handoffLevel{Email: "secondary@example.invalid"}, Lead: &handoffLevel{Email: "lead@example.invalid"}}, ack)
}
func escalationTimeline(route handoffRoute, ack int) []escalationView {
	start := time.Now().UTC().Truncate(time.Second)
	ec := escalationCase{id: "sample", host: route.Host, unit: route.Unit, route: route}
	h := handoffService{records: map[string]handoffRecord{}}
	var out []escalationView
	at := start
	for j, l := range ec.route.levels() {
		at = at.Add(time.Duration(l.After) * time.Minute)
		v := h.stage(ec, at, nil)
		if v.AcknowledgedBy != "" || v.Level != j {
			break
		}
		h.records[ec.deliveryKey(l.destinations()[0])] = handoffRecord{State: "simulated", Received: at}
		if j+1 == ack {
			h.records[ec.ackKey()] = handoffRecord{State: "acknowledged", Step: j, Since: at, Actor: "sample-operator"}
		}
		out = append(out, h.stage(ec, at, nil))
	}
	return out
}

func registerEscalation(mux *http.ServeMux, c *conversationCoordinator) {
	mux.HandleFunc("GET /api/autopilot/handoff/preview", func(w http.ResponseWriter, r *http.Request) {
		if museumActor(r).Role != "admin" {
			http.Error(w, "관리자 전용", 403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, map[string]any{"mode": "preview", "sent": 0, "unanswered": escalationSample(0), "acknowledged": escalationSample(2)})
	})
	mux.HandleFunc("POST /api/autopilot/handoff/ack", func(w http.ResponseWriter, r *http.Request) {
		a := museumActor(r)
		if a.ID == "" || a.Role != "admin" && a.Role != "operator" {
			http.Error(w, "접수 권한이 필요합니다", 403)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		d.DisallowUnknownFields()
		if d.Decode(&req) != nil || req.ID == "" {
			http.Error(w, "장애 ID가 필요합니다", 400)
			return
		}
		if c.sweep == nil {
			http.Error(w, "알림 미설정", 409)
			return
		}
		if code := c.sweep.alerts.acknowledge(c, a, req.ID, time.Now().UTC()); code != 200 {
			http.Error(w, "접수 권한과 최신 알림 상태를 확인한 후 다시 시도하세요.", code)
			return
		}
		respond(w, 200, map[string]bool{"acknowledged": true})
	})
}
