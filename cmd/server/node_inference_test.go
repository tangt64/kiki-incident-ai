package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionReleaseReviewScope(t *testing.T) {
	a := core.Incident{ID: "a", Host: "host", NodeID: "n1", Unit: "session-12.scope", Status: "open", Evidence: []core.Evidence{{Process: "sd-pam", Source: "ssh-journal:test", Message: "pam_systemd(login:session): Failed to release session: Access denied"}}}
	b := a
	b.Evidence = append([]core.Evidence(nil), a.Evidence...)
	b.Evidence[0].Process = "(sd-pam)"
	b.ID = "b"
	b.Unit = "session-47.scope"
	if !core.IsPAMReleaseFailure(a) || groupKey(a) != groupKey(b) {
		t.Fatal("missing group")
	}
	if scope, _ := core.IncidentScope(a, true, time.Now()); scope != "review" {
		t.Fatal(scope)
	}
	b.NodeID = "n2"
	if groupKey(a) == groupKey(b) {
		t.Fatal("registration mixed")
	}
	b = a
	b.Evidence = append(b.Evidence, core.Evidence{Message: "new fault"})
	if core.IsPAMReleaseFailure(b) {
		t.Fatal("mixed signal")
	}
	b = a
	b.ArchivedEvidenceCount = 1
	if core.IsPAMReleaseFailure(b) {
		t.Fatal("archive missing")
	}
}
func TestScheduledGateAndInteractiveSharing(t *testing.T) {
	t.Setenv("INCIDENT_AGENT_PARALLEL", "1")
	s := &llmSettings{}
	s.health.GPU = &gpuSample{At: time.Now(), Percent: 99}
	analyzer := nodeAnalyzer(nil, s, nil)
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer stop()
	if _, _, err := analyzer.Admit(ctx, true); err == nil {
		t.Fatal("GPU gate bypassed")
	}
	ctx2, stop2 := context.WithTimeout(context.Background(), time.Second)
	defer stop2()
	_, done, e := analyzer.Admit(ctx2, false)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()
	c := investigator.Client{Endpoint: srv.URL + "/v1/chat/completions", Admit: s.interactiveGate("investigator")}
	ctx3, cancel := context.WithTimeout(ctx2, 50*time.Millisecond)
	defer cancel()
	if _, err := c.Ask(ctx3, "test", "", nil); err == nil {
		t.Fatal("shared slot bypassed")
	}
	done()
	if _, err := c.Ask(ctx2, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if len(s.budget.slots) != 0 || s.budget.waiting != 0 {
		t.Fatal("leaked slots")
	}
}
