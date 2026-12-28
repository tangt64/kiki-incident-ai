package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPAMCorrelationClosure(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.RegisterNode("host", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	n := NodeStatus{Host: r.Host, NodeID: r.ID, Address: r.Address}
	add := func(id string, stamp time.Time) {
		s.state.Events = append(s.state.Events, Event{ID: id, Time: stamp, Host: n.Host, NodeID: n.NodeID, Source: "ssh-journal:test", Unit: "session-" + id + ".scope", Command: "(sd-pam)", Message: "pam_systemd(login:session): Failed to release session: Access denied", Severity: "error"})
		if _, err := s.Correlate(); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	add("1", past)
	add("2", past)
	g := s.List()
	if len(g) != 1 || len(g[0].Evidence) != 2 || g[0].Evidence[1].SessionUnit != "session-2.scope" {
		t.Fatal("group")
	}
	if s.ClosePAMGroup(n, g, time.Now(), map[string]bool{"session-2.scope": true}) == nil {
		t.Fatal("active")
	}
	add("3", past)
	if s.ClosePAMGroup(n, g, time.Now(), map[string]bool{}) == nil {
		t.Fatal("stale")
	}
	if err := s.ClosePAMGroup(n, s.List(), time.Now(), map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if s.List()[0].Status != "resolved" {
		t.Fatal("not closed")
	}
	add("4", time.Now())
	if len(s.List()) != 2 || s.ClosePAMGroup(n, s.List(), time.Now(), map[string]bool{}) == nil {
		t.Fatal("recurrence")
	}
}
