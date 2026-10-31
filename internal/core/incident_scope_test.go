package core

import (
	"testing"
	"time"
)

func TestIncidentScopeKeepsBacklogSeparateWithoutResolving(t *testing.T) {
	now := time.Now().UTC()
	base := Incident{Host: "node", Key: "node|app.service", Unit: "app.service", Status: "open", LastSeen: now}
	for _, tc := range []struct {
		name       string
		registered bool
		change     func(*Incident)
		want       string
	}{
		{"current", true, func(*Incident) {}, "current"},
		{"removed", false, func(*Incident) {}, "history"},
		{"old", true, func(v *Incident) { v.LastSeen = now.Add(-time.Hour) }, "current"},
		{"future", true, func(v *Incident) { v.LastSeen = now.Add(time.Hour) }, "current"},
		{"healthy", true, func(v *Incident) { v.ResponseDecision = &ResponseDecision{Need: "unnecessary", CheckedAt: now} }, "review"},
		{"session", true, func(v *Incident) { v.Unit = "session-1.scope" }, "review"},
		{"done", true, func(v *Incident) { v.Status = "resolved" }, "done"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := base
			tc.change(&v)
			before := v.Status
			got, _ := IncidentScope(v, tc.registered, now)
			if got != tc.want || v.Status != before {
				t.Fatalf("scope=%s status=%s", got, v.Status)
			}
		})
	}
}
