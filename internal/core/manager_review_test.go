package core

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUserHistoryAtomicDispatch(t *testing.T) {
	for _, scenario := range []string{"valid", "stale", "unknown", "duplicate", "mismatch", "failed-bus", "bad-count", "replay", "missing-proof", "forged-result"} {
		t.Run(scenario, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.RegisterNode("www.terminal-lab.kr", "192.0.2.15")
			if err != nil {
				t.Fatal(err)
			}
			n := NodeStatus{Host: a.Host, Address: a.Address, NodeID: a.ID}
			start := time.Now().UTC().Add(-12 * time.Second)
			stamp := start.Add(-3 * time.Hour)
			i := Incident{ID: "p", NodeID: n.NodeID, Host: n.Host, Key: n.Host + "|" + labManager, Unit: labManager, FirstSeen: stamp, LastSeen: stamp, Status: "open"}
			add := func(m, process string) {
				e := Evidence{Source: "ssh-journal:" + n.Address, EventID: fmt.Sprint(len(i.Evidence)), Process: process, Message: m, Time: stamp, Severity: "error"}
				if process == "conmon" {
					e.Container = strings.Repeat("a", 64)
				}
				if process == "dbus-broker" {
					e.Severity = "warning"
				}
				i.Evidence = append(i.Evidence, e)
			}
			add("Peer :1.45 is being disconnected as it sent a message with an invalid header.", "dbus-broker")
			for j := 0; j < 450; j++ {
				add("status: 503,", "conmon")
			}
			add("Failed to start Recover unhealthy Terminal Lab containers.", "systemd")
			if scenario == "unknown" {
				add("Failed to start unfamiliar service.", "systemd")
			}
			if scenario == "duplicate" {
				i.Evidence[1].EventID = i.Evidence[0].EventID
			}
			s.state.Incidents = []Incident{i}
			if err = s.CompactEvidence(); err != nil {
				t.Fatal(err)
			}
			i = s.List()[0]
			rows, h, err := s.ReviewEvidence(i)
			if scenario == "duplicate" {
				if err == nil {
					t.Fatal("duplicate")
				}
				return
			}
			if h == nil || err != nil || i.ArchivedEvidenceCount == 0 {
				t.Fatal(err)
			}
			for j, r := range rows {
				rows[j].Verified = r.Kind == UserBusHistory && scenario != "failed-bus" || r.Domain == "health" || scenario == "forged-result"
			}
			if scenario == "bad-count" {
				rows[0].Count++
				rows[1].Count--
			}
			if scenario == "stale" {
				s.state.Incidents[0].LastSeen = time.Now()
			}
			if scenario == "mismatch" {
				n.Address = "192.0.2.19"
			}
			p := map[string]ManagerProof{i.ID: {Invocation: strings.Repeat("a", 32), Started: start.Unix(), Finished: start.Unix() + 6}}
			if scenario == "missing-proof" {
				p = nil
			}
			save := func() error {
				return s.SaveCauseChecksWithManager(n, map[string]Incident{i.ID: i}, map[string][]CauseReview{i.ID: rows}, start, p)
			}
			err = save()
			if scenario == "mismatch" {
				if err == nil {
					t.Fatal("address")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "replay" {
				if err = save(); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "valid" && scenario != "replay" {
				if len(s.state.Incidents) != 1 || s.state.Incidents[0].Status == "resolved" {
					t.Fatal("unsafe close")
				}
				return
			}
			s, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(s.state.Incidents) != 2 {
				t.Fatal(len(s.state.Incidents))
			}
			v, c := s.state.Incidents[0], s.state.Incidents[1]
			if v.Status != "resolved" || v.AgentReview.Cause != "user-manager" || v.ArchivedEvidenceCount != i.ArchivedEvidenceCount || c.Status != "open" || c.Unit != "" || len(c.Evidence) != 450 || len(v.Related) != 1 || v.Related[0] != c.ID || c.Related[0] != v.ID {
				t.Fatal("invalid dispatch")
			}
			for _, r := range v.CauseChecks {
				if r.Domain == "unavailable" && (r.FollowUp != c.ID || r.Verified || r.ClosedAt != nil) {
					t.Fatal("lost child")
				}
			}
			s.state.Events = []Event{{ID: "fresh", Time: start, Source: "ssh-journal:" + n.Address, Host: n.Host, NodeID: n.NodeID, Unit: labManager, Severity: "error", Container: strings.Repeat("a", 64), Command: "conmon", Message: "status: 503,"}}
			count, err := s.Correlate()
			if err != nil || count != 0 || len(s.state.Incidents) != 2 || !s.state.Incidents[1].LastSeen.Equal(start) {
				t.Fatal("duplicate followup", count, err)
			}
		})
	}
}
