package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCauseArchive(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "store.json"))
	if e != nil {
		t.Fatal(e)
	}
	node, e := s.RegisterNode("host", "192.0.2.1")
	if e != nil {
		t.Fatal(e)
	}
	n := NodeStatus{Host: node.Host, NodeID: node.ID, Address: node.Address}
	i := Incident{Host: n.Host, ID: "m", NodeID: n.NodeID, Unit: "libpod-conmon-" + strings.Repeat("a", 64) + ".scope", Status: "open", LastSeen: time.Now().Add(-time.Hour * 2)}
	i.Evidence = []Evidence{{Message: "unknown failure"}, {Message: "error asking ring for who should run the compactor"}, {Message: "POST /loki/api/v1/push (500)"}}
	for k := 0; k < 401; k++ {
		i.Evidence = append(i.Evidence, Evidence{Message: "level=info ok"})
	}
	s.state.Incidents = []Incident{i}
	if err := s.CompactEvidence(); err != nil {
		t.Fatal(err)
	}
	i = s.List()[0]
	rows, err := s.CauseBreakdown(i)
	if err != nil || len(rows) != 4 {
		t.Fatal(err, rows)
	}
	for j := range rows {
		rows[j].Verified = true
	}
	if err = s.SaveCauseChecks(n, map[string]Incident{i.ID: i}, map[string][]CauseReview{i.ID: rows}, time.Now().Add(-2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if s.List()[0].Status != "open" {
		t.Fatal("mixed archive closed")
	}
}
