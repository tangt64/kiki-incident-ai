package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestObservedSafeguards(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	node, e := s.RegisterNode("host", "192.0.2.10")
	if e != nil {
		t.Fatal(e)
	}
	n := NodeStatus{Host: node.Host, Address: node.Address, NodeID: node.ID}
	s.state.Incidents = []Incident{{ID: "a", Host: n.Host, NodeID: n.NodeID, Unit: "dbus-broker.service", LastSeen: time.Now().Add(-time.Hour), Status: "open", Evidence: []Evidence{{Message: "first"}}}}
	i := s.List()[0]
	closeOne := func() error {
		return s.CloseObserved(n, map[string]Incident{"a": i}, map[string]string{"a": "verified"}, time.Now().Add(-2*time.Second))
	}
	n.Address = "192.0.2.20"
	if closeOne() == nil {
		t.Fatal("address changed")
	}
	n.Address = node.Address
	s.state.Incidents[0].Evidence[0].Message = "changed"
	if closeOne() == nil {
		t.Fatal("evidence changed")
	}
	i = s.List()[0]
	if err := closeOne(); err != nil {
		t.Fatal(err)
	}
	v := s.List()[0]
	if v.Status != "resolved" || v.VerifiedAt == nil || v.AgentReview == nil || len(v.Evidence) != 1 {
		t.Fatal("history")
	}
	if closeOne() == nil {
		t.Fatal("duplicate")
	}
}

func TestLinkedObservationStaleParent(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	node, err := s.RegisterNode("h", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	n := NodeStatus{Host: "h", Address: node.Address, NodeID: node.ID}
	seen := time.Now().Add(-40 * 24 * time.Hour)
	primary := Incident{ID: "a", Unit: "sshd.service", Host: "h", NodeID: n.NodeID, Status: "open", LastSeen: seen, Evidence: []Evidence{{Message: "event"}}}
	extra := primary
	extra.Unit = ""
	extra.ID = "b"
	s.state.Incidents = []Incident{extra, primary}
	commit := func() error {
		return s.CloseLinkedObservations(n, map[string]Incident{"a": primary, "b": extra}, map[string]string{"a": "ok", "b": "linked"}, map[string]string{"b": "a"}, time.Now().Add(-2*time.Second))
	}
	s.state.Incidents[1].LastSeen = time.Now()
	if commit() == nil || s.state.Incidents[0].Status != "open" {
		t.Fatal("stale parent")
	}
	s.state.Incidents[1] = primary
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	for _, v := range s.state.Incidents {
		if v.Status != "resolved" || len(v.Evidence) != 1 || v.AgentReview.Cause != "sshd.service" {
			t.Fatal(v)
		}
	}
}
