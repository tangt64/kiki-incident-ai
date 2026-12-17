package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
)

func TestProxyReview(t *testing.T) {
	id := strings.Repeat("a", 64)
	e := core.Evidence{Source: "ssh-journal:host", Process: "conmon", Container: id, Severity: "error", Message: "[WARNING]  (123) : Proxy route_1 stopped (cumulated conns: FE: 1, BE: 2)."}
	i := core.Incident{Unit: "user@10.service", Evidence: []core.Evidence{e}}
	up := func() map[string]bool {
		return map[string]bool{"portal_app/portal1": true, "portal_app/portal2": true, "portal_web/web": true, "route_1/BACKEND": true}
	}
	state := []proxyState{{id, up()}, {strings.Repeat("b", 64), up()}}
	if !hasProxy(i) || !proxyCovers(i, state) {
		t.Fatal("pair")
	}
	delete(state[1].Up, "route_1/BACKEND")
	if proxyCovers(i, state) {
		t.Fatal("missing route")
	}
	e.Message = "[WARNING]  (123) : Server portal_app/portal1 is going DOWN for maintenance. 1 active and 0 backup servers left. 0 sessions active, 0 requeued, 0 remaining in queue."
	if proxyKey(e) != "portal_app/portal1" {
		t.Fatal("maintenance")
	}
	e.Message = strings.Replace(e.Message, "0 sessions", "2 sessions", 1)
	if proxyKey(e) != "" {
		t.Fatal("live sessions")
	}
}
