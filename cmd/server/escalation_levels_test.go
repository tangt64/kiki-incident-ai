package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func testLadder(t *testing.T) (*handoffService, *conversationCoordinator, handoffRound, string) {
	t.Helper()
	h, c, r, _, _ := handoffFixture(t, "https://example.invalid/first", false)
	h.cfg.Routes[0].Secondary = &handoffLevel{Webhook: "https://example.invalid/second"}
	h.cfg.Routes[0].Lead = &handoffLevel{Webhook: "https://example.invalid/lead"}
	h.cfg.Routes[0].Responders = []string{"operator-a"}
	id := ""
	for _, i := range c.store.List() {
		if i.Unit == "blocked.service" {
			id = i.ID
		} else {
			delete(r.rows, i.ID)
		}
	}
	c.sweep.alerts = h
	return h, c, r, id
}
func TestHandoffLevelsPreview(t *testing.T) {
	h, c, r, id := testLadder(t)
	start := time.Now().UTC()
	for _, tc := range []struct{ at, level, due int }{{0, 0, 0}, {10, 0, 1}, {24, 0, 0}, {25, 1, 1}, {54, 1, 0}, {55, 2, 1}, {99, 2, 0}} {
		if !h.process(context.Background(), c, r, start.Add(time.Duration(tc.at)*time.Minute)) {
			t.Fatal(tc)
		}
		s := h.status()
		if len(s.Items) != 1 || s.Items[0].ID != id || s.Items[0].Level != tc.level || s.Due != tc.due || s.Accepted != 0 {
			t.Fatalf("%+v -> %+v", tc, s)
		}
	}
	if _, err := os.Stat(h.path); !os.IsNotExist(err) {
		t.Fatal("preview wrote live ledger")
	}
}
func TestHandoffAckAuthorizationAndStop(t *testing.T) {
	h, c, r, id := testLadder(t)
	start := time.Now().UTC()
	for _, m := range []int{0, 10, 25} {
		h.process(context.Background(), c, r, start.Add(time.Duration(m)*time.Minute))
	}
	mux := http.NewServeMux()
	registerEscalation(mux, c)
	ack := func(actor issuedToken, body string) int {
		req := httptest.NewRequest("POST", "/api/autopilot/handoff/ack", strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), principalKey{}, actor)))
		return w.Code
	}
	actor := issuedToken{ID: "operator-a", Role: "operator"}
	body := fmt.Sprintf(`{"id":%q}`, id)
	if ack(issuedToken{ID: actor.ID, Role: "viewer"}, body) != 403 || ack(issuedToken{ID: "other", Role: "operator"}, body) != 403 || ack(actor, `{"id":"test","actor":"fake"}`) != 400 {
		t.Fatal("access control")
	}
	if ack(actor, body) != 200 || ack(actor, body) != 200 {
		t.Fatal("acknowledgement failed")
	}
	h.process(context.Background(), c, r, start.Add(2*time.Hour))
	v := h.forActor(actor)
	if len(v.Items) != 1 || v.Items[0].AcknowledgedBy != actor.ID || v.Items[0].Next != nil || v.Items[0].Level != 1 || len(h.forActor(issuedToken{Role: "operator", ID: "other"}).Items) != 0 {
		t.Fatal(v)
	}
	if i, _ := c.store.Get(id); i.Status == "resolved" {
		t.Fatal("ack closed incident")
	}
}
func TestHandoffDeliveryClockAndPersistence(t *testing.T) {
	h, c, r, id := testLadder(t)
	now := time.Now().UTC()
	i, _ := c.store.Get(id)
	route := h.cfg.Routes[0]
	route.Secondary.After = 5
	h.cfg.Routes[0] = route
	ec := escalationCase{id: id, node: i.NodeID, host: i.Host, unit: i.Unit, route: route}
	k := ec.deliveryKey(route.levels()[0].destinations()[0])
	h.records[k] = handoffRecord{State: handoffUnknown, Last: now}
	if v := h.stage(ec, now.Add(time.Hour), nil); v.Level != 0 || v.Next != nil {
		t.Fatal(v)
	}
	h.records[k] = handoffRecord{State: handoffAccepted, Received: now, Last: now}
	if v := h.stage(ec, now.Add(4*time.Minute), nil); v.Level != 0 || v.Next == nil || !v.Next.Equal(now.Add(5*time.Minute)) {
		t.Fatal(v)
	}
	if v := h.stage(ec, now.Add(3*time.Hour), nil); v.Level != 1 || v.Received != nil {
		t.Fatal(v)
	}
	// Test a previously accepted record without invoking any transport.
	h.cfg.Send = true
	h.process(context.Background(), c, r, now)
	if h.acknowledge(c, issuedToken{Role: "admin", ID: "test"}, id, now) != 200 {
		t.Fatal("ack")
	}
	raw, _ := json.Marshal(h.cfg)
	if err := os.WriteFile(h.path+".cfg", raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopened := openHandoff(h.path+".cfg", strings.TrimSuffix(h.path, ".handoff.json"))
	if v := reopened.stage(ec, now.Add(time.Hour), nil); v.AcknowledgedBy != "test" || v.Level != 0 || v.Next != nil {
		t.Fatal(v)
	}
}
func TestHandoffPreviewWithoutConfig(t *testing.T) {
	mux := http.NewServeMux()
	registerEscalation(mux, &conversationCoordinator{})
	for _, role := range []string{"admin", "viewer", "operator"} {
		req := httptest.NewRequest("GET", "/api/autopilot/handoff/preview", nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: role})))
		if role != "admin" {
			if w.Code != 403 {
				t.Fatal(role)
			}
			continue
		}
		var out struct {
			Mode                     string
			Unanswered, Acknowledged []escalationView
			Sent                     int
		}
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Mode != "preview" || out.Sent != 0 || len(out.Unanswered) != 3 || len(out.Acknowledged) != 2 || out.Acknowledged[1].AcknowledgedBy == "" || out.Unanswered[2].Received.Sub(*out.Unanswered[0].Received) != 45*time.Minute {
			t.Fatal(w.Body.String())
		}
	}
}
func TestHandoffRejectBrokenLadder(t *testing.T) {
	h, _, _, _ := testLadder(t)
	for _, bad := range []string{"missing", "duplicate", "negative"} {
		route := h.cfg.Routes[0]
		switch bad {
		case "missing":
			route.Secondary = nil
		case "duplicate":
			route.Lead = &handoffLevel{Webhook: route.Webhook}
		case "negative":
			route.Lead = &handoffLevel{Webhook: "https://example.invalid/lead", After: -2}
		}
		raw, _ := json.Marshal(handoffConfig{Routes: []handoffRoute{route}, WaitMinutes: 10})
		if err := os.WriteFile(h.path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, valid := readHandoffConfig(h.path); valid {
			t.Fatal(bad)
		}
	}
}
