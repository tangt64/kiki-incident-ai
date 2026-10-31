package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func autoReadyFixture(t *testing.T) (*conversationCoordinator, core.Incident, core.Incident) {
	t.Helper()
	s, e := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RegisterNode("node", "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	runner := &runbookService{store: s, execution: true, busy: make(chan struct{}, 1)}
	c := &conversationCoordinator{store: s, runbooks: runner, automation: &automationSettings{value: automationConfig{Enabled: true}}, autopilot: &autopilotRuntime{}}
	makeIncident := func(unit, message string) core.Incident {
		b, _ := json.Marshal(map[string]string{"_HOSTNAME": "node", "UNIT": unit, "PRIORITY": "3", "MESSAGE": message})
		if _, e = s.Ingest(strings.NewReader(string(b)+"\n"), "journal", "node", 1); e != nil {
			t.Fatal(e)
		}
		if _, e = s.Correlate(); e != nil {
			t.Fatal(e)
		}
		var i core.Incident
		for _, v := range s.List() {
			if v.Unit == unit {
				i = v
			}
		}
		if _, e = s.Diagnose(i.ID); e != nil {
			t.Fatal(e)
		}
		if e = s.Approve(i.ID, "engineer"); e != nil {
			t.Fatal(e)
		}
		i, _ = s.Get(i.ID)
		p, e := remediationFor(i, runner)
		if e != nil {
			t.Fatal(e)
		}
		inventory, e := runner.inventoryFor(i)
		if e != nil {
			t.Fatal(e)
		}
		if e = s.AuthorizeAutoRemediation(i.ID, playbookFingerprint([]byte(p.RepairPlaybook), inventory), "admin"); e != nil {
			t.Fatal(e)
		}
		i, _ = s.Get(i.ID)
		return i
	}
	ready := makeIncident("ready.service", "ready.service: Failed with result 'exit-code'.")
	blocked := makeIncident("blocked.service", "blocked.service: Failed with result 'exit-code'. configuration error")
	if _, e = s.SaveInspection(core.NodeInspection{Host: "node", Status: "critical", At: time.Now().UTC()}); e != nil {
		t.Fatal(e)
	}
	return c, ready, blocked
}
func TestBlockedIncidentDoesNotStarveApprovedRepair(t *testing.T) {
	c, ready, blocked := autoReadyFixture(t)
	inspections := c.store.Inspections("node", 1)
	p, _ := remediationFor(blocked, c.runbooks)
	if c.audit(blocked, p, inspections) == nil {
		t.Fatal("blocked fixture not blocked")
	}
	selected, _ := c.repairCandidate(inspections)
	if selected.ID != ready.ID {
		t.Fatalf("selected blocked %s over eligible %s", selected.ID, ready.ID)
	}
	calls := 0
	c.runbooks.invoke = func(_ context.Context, _ core.Incident, mode string) ([]byte, error) {
		if mode == "list" {
			return []byte("    hosts (1):\n      node\n"), nil
		}
		if mode == "execute" {
			calls++
		}
		return []byte("ok"), nil
	}
	c.round(context.Background(), "test", inspections)
	if calls != 1 {
		t.Fatalf("eligible work did not execute: %d", calls)
	}
	i, _ := c.store.Get(blocked.ID)
	if len(i.RunbookRuns) != 0 {
		t.Fatal("blocked incident executed")
	}
	c.round(context.Background(), "test", inspections)
	if calls != 1 {
		t.Fatal("completed repair repeated")
	}
}
func TestAutopilotReadinessExplainsApprovalAndRealLifecycle(t *testing.T) {
	c, ready, blocked := autoReadyFixture(t)
	rows, counts := c.readiness(nil)
	if counts["ready"] != 1 || counts["blocked"] != 1 {
		t.Fatalf("wrong counts %v rows %+v", counts, rows)
	}
	for _, v := range rows {
		if v.ID == blocked.ID && !strings.Contains(v.Reason, "configuration error") {
			t.Fatalf("wrong block reason %+v", v)
		}
	}
	ctx, finish, e := c.autopilot.begin(context.Background(), ready.Host, c.automation)
	if e != nil {
		t.Fatal(e)
	}
	defer finish()
	c.autopilot.stage(ready.Host, ready.Unit, ready.ID, "실행 전 점검")
	_, counts = c.readiness(c.autopilot.status())
	if counts["running"] != 1 || counts["ready"] != 0 {
		t.Fatal("running work shown as waiting")
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	if c.autopilot.status()[0].StartedAt.IsZero() {
		t.Fatal("missing actual start time")
	}
	finish()
	_, counts = c.readiness(c.autopilot.status())
	if counts["running"] != 0 {
		t.Fatal("completed runtime shown as running")
	}
	mux := http.NewServeMux()
	registerAutopilot(mux, "root", c.store, c.automation, c.autopilot, nil, true, c)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/autopilot", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "configuration error") || !strings.Contains(w.Body.String(), "checked_at") {
		t.Fatal(w.Body.String())
	}
}
func TestAutopilotRejectsOperatorAutoAuthorization(t *testing.T) {
	tokens := &tokenRegistry{path: filepath.Join(t.TempDir(), "tokens.json")}
	_, secret, e := tokens.create("operator")
	if e != nil {
		t.Fatal(e)
	}
	h := apiAccess("root", tokens, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("operator bypassed administrator approval") }))
	req := httptest.NewRequest("POST", "/api/incidents/any/remediation/authorize-auto", strings.NewReader("{}"))
	req.Header.Set("X-Incident-Token", secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestRemovedNodeRemainsHistoryWithoutClaimingRecovery(t *testing.T) {
	c, ready, _ := autoReadyFixture(t)
	if err := c.store.RemoveNode("node"); err != nil {
		t.Fatal(err)
	}
	rows, _ := c.readiness(nil)
	for _, row := range rows {
		if row.Scope != "history" || row.State == "ready" {
			t.Fatalf("removed node looks actionable: %+v", row)
		}
	}
	i, _ := c.store.Get(ready.ID)
	if i.Status == "resolved" || i.VerifiedAt != nil {
		t.Fatal("classification fabricated recovery")
	}
}

func TestStatusIncludesMonitorHealthForSidebar(t *testing.T) {
	c, _, _ := autoReadyFixture(t)
	c.monitorStatus = func() any { return map[string]any{"last_run": time.Now().UTC(), "last_error": "probe failed"} }
	mux := http.NewServeMux()
	registerAutopilot(mux, "root", c.store, c.automation, c.autopilot, nil, true, c)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/autopilot/status", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "probe failed") || !strings.Contains(w.Body.String(), "checked_at") {
		t.Fatal(w.Body.String())
	}
}
