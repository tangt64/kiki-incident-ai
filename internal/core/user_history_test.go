package core

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUserHistoryPreservesUnresolved(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.RegisterNode("host", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	n := NodeStatus{NodeID: a.ID, Address: a.Address, Host: a.Host}
	stamp := time.Now().UTC().Add(-72 * time.Hour)
	i := Incident{ID: "manager", Host: a.Host, NodeID: a.ID, Key: "host|user@123.service", Unit: "user@123.service", LastSeen: stamp, Status: "open"}
	add := func(process, container, level, msg string) {
		e := Evidence{Time: stamp, EventID: fmt.Sprint(len(i.Evidence)), Message: msg, Source: "ssh-journal:" + a.Address, Severity: level, Process: process, Container: container}
		if process == "" {
			e.Source = "loki:" + a.Host
		}
		i.Evidence = append(i.Evidence, e)
	}
	cid := strings.Repeat("a", 64)
	for j := 0; j < 450; j++ {
		add("dbus-broker", "", "warning", "Peer :1.42 is being disconnected as it sent a message with an invalid header.")
	}
	add("systemctl", "", "error", "Failed to print table: Broken pipe")
	add("", "", "error", "conmon "+cid[:20]+" <nwarn>: Failed to open cgroups file: /sys/fs/cgroup/user.slice/user-123.slice/user@123.service/user.slice/libpod-"+cid+".scope/container/memory.events")
	add("conmon", cid, "error", "2026/12/18 00:00:00 [notice] 1#1: worker process 8 exited with code 0")
	add("conmon", cid, "error", "2026/12/18 00:00:00 [notice] 1#1: worker process 8 exited with code 1")
	add("conmon", cid, "error", "status: 503,")
	add("conmon", cid, "error", "status: 409,")
	add("conmon", cid, "error", "unknown")
	s.state.Incidents = []Incident{i}
	if err = s.CompactEvidence(); err != nil {
		t.Fatal(err)
	}
	i = s.List()[0]
	rows, h, err := s.ReviewEvidence(i)
	if err != nil || h == nil || h.User != i.Unit || h.Exits[cid] != stamp.UnixMicro() || len(h.Pipe) != 1 {
		t.Fatal(err, h)
	}
	for j, r := range rows {
		switch r.Kind {
		case UserBusHistory, UserExitHistory, UserPipeHistory, WorkerHistory:
			rows[j].Verified = true
		}
	}
	if err = s.SaveCauseChecks(n, map[string]Incident{i.ID: i}, map[string][]CauseReview{i.ID: rows}, time.Now().Add(-9*time.Second)); err != nil {
		t.Fatal(err)
	}
	v := s.List()[0]
	if v.Status != "open" || v.VerifiedAt != nil || v.ArchivedEvidenceCount != i.ArchivedEvidenceCount {
		t.Fatal(v.Status)
	}
	count := 0
	for _, r := range v.CauseChecks {
		if r.ClosedAt != nil {
			count += r.Count
		}
	}
	if count != 453 {
		t.Fatal(count, v.CauseChecks)
	}
	again, h, err := s.ReviewEvidence(v)
	if h != nil || err != nil || len(again) != len(rows) {
		t.Fatal("already verified")
	}
	v.CauseChecks = nil
	if _, h, _ = s.ReviewEvidence(v); h == nil {
		t.Fatal("new evidence")
	}
}
