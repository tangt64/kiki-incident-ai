package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMountScope(t *testing.T) {
	for _, mixed := range []bool{true, false} {
		s, err := Open(filepath.Join(t.TempDir(), "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		x, err := s.RegisterNode("host", "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		n := NodeStatus{Host: x.Host, NodeID: x.ID, Address: x.Address}
		stamp := time.Now().UTC().Add(-time.Hour)
		e := Evidence{Time: stamp, Source: "ssh-journal:server", Severity: "warning", Message: cgroupWarning}
		i := Incident{ID: "kernel", Key: "host|" + e.Source, Host: x.Host, NodeID: x.ID, Status: "open", LastSeen: stamp}
		for j := 0; j < 450; j++ {
			i.Evidence = append(i.Evidence, e)
		}
		if mixed {
			i.Evidence = append(i.Evidence, Evidence{Time: stamp, Message: "rcu: stall"})
		}
		s.state.Incidents = []Incident{i}
		if err = s.CompactEvidence(); err != nil {
			t.Fatal(err)
		}
		i = s.List()[0]
		rows, err := s.CauseBreakdown(i)
		if err != nil {
			t.Fatal(err)
		}
		for j := range rows {
			rows[j].Verified = rows[j].Kind == CgroupMountCause
		}
		if err = s.SaveCauseChecks(n, map[string]Incident{i.ID: i}, map[string][]CauseReview{i.ID: rows}, time.Now().Add(-2*time.Second)); err != nil {
			t.Fatal(err)
		}
		v := s.List()[0]
		if (v.Status == "resolved") == mixed || v.CauseChecks[0].ClosedAt == nil || v.CauseChecks[0].Count != 450 || v.ArchivedEvidenceCount != i.ArchivedEvidenceCount {
			t.Fatal(v.Status, v.CauseChecks)
		}
		e.Message = strings.Replace(e.Message, "dev cgroup2", "dev sda", 1)
		if scopedMount(e) {
			t.Fatal("other mount")
		}
	}
}
