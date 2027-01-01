package core

import (
	"strings"
	"testing"
	"time"
)

func TestManagerMaintenanceEvidence(t *testing.T) {
	i := Incident{NodeID: "n", Host: "www.terminal-lab.kr", Unit: labManager, LastSeen: time.Now().Add(-time.Hour)}
	i.Key = i.Host + "|" + labManager
	id := "12345678-1234-4567-89ab-123456789012"
	e := Evidence{Source: "ssh-journal:node", Severity: "error", Container: strings.Repeat("a", 64), Process: "conmon", EventID: "1", Time: i.LastSeen, Message: "[migration] observation deferred " + id}
	es := []Evidence{e, e, e}
	es[1].EventID = "2"
	es[2].EventID = "3"
	es[2].Message = "Failed to start Terminal Lab PostgreSQL backup."
	es[2].Process = "systemd"
	es[2].Container = ""
	rows, h, err := userBreakdown(i, es)
	if err != nil || len(rows) != 2 || len(h.Migrations) != 1 || h.Migrations[0] != id {
		t.Fatalf("bad scope %+v %v", rows, err)
	}
	for _, r := range rows {
		r.Verified = true
		if !userCauseReady(i, r, time.Now()) || userCauseReady(i, r, r.Last.Add(time.Minute)) {
			t.Fatal("hold-down")
		}
	}
	es[0].Message += ";other"
	es[1].Source = "ssh-journal:changed"
	_, h, _ = userBreakdown(i, es)
	if len(h.Migrations) != 0 {
		t.Fatal("mixed journal")
	}
}

func TestPreserveRetiredMigrationUntilRecurrence(t *testing.T) {
	now := time.Now()
	row := CauseReview{Domain: "migration", Kind: domains["migration"].name, Count: 49, Last: now.Add(-time.Hour), ClosedAt: &now, Verified: true}
	item := Incident{Host: "www.terminal-lab.kr", CauseChecks: []CauseReview{row}}
	event := Event{Message: "[perf] slow-api {", Severity: "error", Source: "ssh-journal:node", Time: now, ID: "event"}
	preserveUserChecks(&item, event)
	if len(item.CauseChecks) != 1 || item.CauseChecks[0].ClosedAt != &now {
		t.Fatal("lost historical receipt")
	}
	for _, m := range []string{"[migration] observation deferred 12345678-1234-4567-89ab-123456789012", "[MIGRATION] new warning", "observation deferred"} {
		item.CauseChecks = []CauseReview{row}
		event.Message = m
		preserveUserChecks(&item, event)
		if len(item.CauseChecks) > 0 {
			t.Fatal("did not invalidate on recurrence")
		}
	}
}
