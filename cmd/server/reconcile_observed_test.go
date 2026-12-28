package main

import (
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestLegacyTimerArchiveProof(t *testing.T) {
	unit := strings.Repeat("d", 64) + "-0123456789abcdef.service"
	for _, tc := range []struct {
		source, comm string
		valid        bool
	}{
		{"ssh-journal:host", "systemd", true},
		{"ssh-journal:other", "systemd", false},
		{"ssh-journal:host", "", false},
		{"ssh-journal:host", "wrapper", false},
	} {
		s, err := core.Open(t.TempDir() + "/observed.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.RegisterNode("host", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-time.Hour).UnixMicro()
		add := func(n int, source, comm string) {
			var data strings.Builder
			for range n {
				at += 1000000
				fmt.Fprintf(&data, `{"_HOSTNAME":"host","__CURSOR":"test-%d","__REALTIME_TIMESTAMP":"%d","_SYSTEMD_UNIT":"user@1002.service","PRIORITY":"4","_COMM":"%s","MESSAGE":"%s: Failed with result 'exit-code'."}`+"\n", at, at, comm, unit)
			}
			if count, err := s.Ingest(strings.NewReader(data.String()), source, "host", n); err != nil || count != n {
				t.Fatal(count, err)
			}
		}
		add(128, "ssh-journal:host", "")
		add(281, tc.source, tc.comm)
		if n, err := s.Correlate(); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if err := s.CompactEvidence(); err != nil {
			t.Fatal(err)
		}
		i := s.List()[0]
		if i.ArchivedEvidenceCount == 0 || i.ArchivedEvidenceCount+len(i.Evidence) != 409 || matchingProof(s, i, observedTarget(i)) != tc.valid {
			t.Fatal(tc, i.ArchivedEvidenceCount, len(i.Evidence))
		}
	}
}

func TestObservedSignals(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, v := range []struct{ unit, key, want string }{
		{"dbus-broker.service", "", "dbus"}, {"run-u13.service", "", "bridge"}, {"run-u13.service;id", "", ""},
		{"user@1002.service", "h|user@1002.service|user-unit|" + id + "-0123456789abcdef.service", "timer"},
		{"user@1002.service", "h|user@1002.service|user-unit|" + id + "-123456789abcdef.service", "timer"},
		{"user@1002.service", "h|user@1002.service|user-unit|" + id + "-123456789abcde.service", "child"},
		{"user@1002.service", "h|user@1002.service|user-unit|" + id[:63] + "-123456789abcdef.service", "child"},
		{"", "h|user@1002.service|" + id + "|http-latency", "latency"}, {"sshd.service", "", ""},
	} {
		if q := observedTarget(core.Incident{Unit: v.unit, Key: v.key}); q.Kind != v.want {
			t.Fatal(q)
		}
	}
	msg := "A security policy denied :1.23 to send method call /org/freedesktop/login1:org.freedesktop.login1.Manager.ReleaseSession to org.freedesktop.login1."
	if !deniedRelease.MatchString(msg) || deniedRelease.MatchString(strings.Replace(msg, "ReleaseSession", "StopSession", 1)) {
		t.Fatal("denied scope")
	}
	if !core.RoutineMonitorLog("ssh-journal:x", `ts=2026-12-17T11:27:38Z level=info msg="usage report sent with success"`, "error") || core.RoutineMonitorLog("ssh-journal:x", `ts=2026-12-17T11:27:38Z level=info msg="usage report failed"`, "error") {
		t.Fatal("report")
	}
}

func TestLegacyChildNeedsIndependentSystemdSource(t *testing.T) {
	s, err := core.Open(t.TempDir() + "/observed.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("host", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for index, comm := range []string{"", "systemd", "unrelated"} {
		line := `{"_HOSTNAME":"host","_SYSTEMD_UNIT":"user@1002.service","PRIORITY":"3","_COMM":"` + comm + `","MESSAGE":"demo.service: Failed with result 'exit-code'."}`
		if _, err = s.Ingest(strings.NewReader(line), "ssh-journal:host", "host", 1); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Correlate(); err != nil {
			t.Fatal(err)
		}
		i := s.List()[0]
		if matchingProof(s, i, observedTarget(i)) != (index == 1) {
			t.Fatalf("unexpected coverage %d %d", index, len(i.Evidence))
		}
	}
}
