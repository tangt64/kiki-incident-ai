package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostHistoryGuard(t *testing.T) {
	for _, scenario := range []string{"ok", "partial", "extra", "stale", "mislabel", "environment", "archive", "missing", "recent"} {
		t.Run(scenario, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.RegisterNode("host", "192.0.2.10")
			if err != nil {
				t.Fatal(err)
			}
			n := NodeStatus{NodeID: a.ID, Address: a.Address, Host: a.Host}
			at := time.Now().UTC().Add(-72 * time.Hour)
			if scenario == "recent" {
				at = time.Now().UTC().Add(-time.Hour)
			}
			i := Incident{ID: "host", Host: a.Host, NodeID: a.ID, Key: "host|ssh-journal:" + a.Address, LastSeen: at, Status: "open"}
			add := func(m string) {
				i.Evidence = append(i.Evidence, Evidence{Time: at, EventID: fmt.Sprint(len(i.Evidence)), Message: m, Source: "ssh-journal:" + a.Address, Severity: "warning"})
			}
			add("hrtimer: interrupt took 3000 ns")
			for j := 0; j < 440; j++ {
				add(cgroupWarning)
			}
			if scenario == "extra" {
				add("rcu: unknown stall")
			}
			if scenario == "environment" {
				i.Environment = "validation"
			}
			s.state.Incidents = []Incident{i}
			if err = s.CompactEvidence(); err != nil {
				t.Fatal(err)
			}
			i = s.List()[0]
			rows, h, err := s.ReviewEvidence(i)
			if err != nil || i.ArchivedEvidenceCount == 0 {
				t.Fatal(err)
			}
			if (h == nil) != (scenario == "extra" || scenario == "environment") {
				t.Fatal("wrong classification")
			}
			for j := range rows {
				rows[j].Verified = true
			}
			switch scenario {
			case "stale":
				s.state.Incidents[0].LastSeen = time.Now()
			case "archive":
				if err := os.Remove(filepath.Join(s.path+".evidence-archives", i.EvidenceArchives[0])); err != nil {
					t.Fatal(err)
				}
			case "partial":
				rows[0].Verified = false
			case "mislabel":
				rows[0].Kind = "other"
			case "missing":
				rows = rows[:1]
			}
			if err := s.SaveCauseChecks(n, map[string]Incident{i.ID: i}, map[string][]CauseReview{i.ID: rows}, time.Now().Add(-9*time.Second)); err != nil {
				t.Fatal(err)
			}
			got := s.List()[0]
			if (got.Status == "resolved") != (scenario == "ok") || got.ArchivedEvidenceCount != i.ArchivedEvidenceCount {
				t.Fatal(got.Status)
			}
			if scenario == "ok" && (got.CauseChecks[1].ClosedAt == nil || got.AgentReview.Cause != "host-history") {
				t.Fatal(got.CauseChecks)
			}
		})
	}
}

// 비식별화한 운영 형식 재현 파일은 소스 트리 밖에 둔다.
func TestHostHistoryReplay(t *testing.T) {
	file := os.Getenv("INCIDENT_REVIEW_FIXTURE")
	if file == "" {
		t.Skip("별도 비식별 자료 사용")
	}
	b, err := os.ReadFile(file)
	var tests [][][4]string
	if err != nil || json.Unmarshal(b, &tests) != nil || len(tests) != 2 {
		t.Fatal(err)
	}
	for k, data := range tests {
		cid := strings.Repeat("f", 64)
		i := Incident{Host: "www.terminal-lab.kr", Key: "www.terminal-lab.kr|ssh-journal:server"}
		if k == 1 {
			i.Key = i.Host + "|user@1002.service|" + cid + "|http-latency"
		}
		for j, x := range data {
			ts, err := time.Parse(time.RFC3339Nano, x[0])
			if err != nil {
				t.Fatal(err)
			}
			e := Evidence{Time: ts, EventID: fmt.Sprint(j), Process: x[2], Severity: x[1], Message: x[3], Source: "ssh-journal:server"}
			if k == 1 {
				e.Container = cid
			}
			i.Evidence = append(i.Evidence, e)
		}
		i.FirstSeen = i.Evidence[0].Time
		i.LastSeen = i.Evidence[len(data)-1].Time
		if k == 1 {
			if !HistoricalRoute(i, "server") {
				t.Fatal("route")
			}
			for j := range i.Evidence {
				r := i.Evidence[j]
				i.Evidence[j].Message = "other"
				if HistoricalRoute(i, "server") {
					t.Fatal(j)
				}
				i.Evidence[j] = r
			}
			continue
		}
		parts, h := hostBreakdown(i, i.Evidence)
		if h == nil || h.CPU != 5 || len(h.Pipe) != 2 || len(h.Release) != 1 || len(parts) != 4 {
			t.Fatal("host", parts, h, idleTrace(i.Evidence, "5"))
		}
		for j := range i.Evidence {
			r := i.Evidence[j]
			i.Evidence[j].Message = "other"
			if _, v := hostBreakdown(i, i.Evidence); v != nil {
				t.Fatal(j)
			}
			i.Evidence[j] = r
		}
	}
}

func TestRouteHistoryGuard(t *testing.T) {
	stamp := time.Now().UTC().Add(-time.Hour * 4)
	id := strings.Repeat("b", 64)
	i := Incident{Host: "www.terminal-lab.kr", Key: "www.terminal-lab.kr|user@99.service|" + id + "|http-latency", FirstSeen: stamp, LastSeen: stamp}
	for j, msg := range []string{"[perf] slow-api {", "requestId: '00000000-0000-0000-0000-000000000001',", "instance: 1,", "role: 'primary',", "method: 'GET',", "path: '/api/cloud-console/actions?observeSsh=1',", "status: 200,", "ms: 1234,", "dbPool: { initialized: true, max: 20, total: 10, idle: 9, waiting: 0 }", "}"} {
		i.Evidence = append(i.Evidence, Evidence{Time: stamp, Source: "ssh-journal:node", Severity: "warning", Container: id, Process: "conmon", Message: msg, EventID: fmt.Sprint(j)})
	}
	if !HistoricalRoute(i, "node") || HistoricalRoute(i, "other") {
		t.Fatal("source")
	}
	for j, m := range map[int]string{4: "method: 'POST',", 5: "path: '/api/board-rooms',", 6: "status: 503,", 8: "dbPool: { initialized: true, max: 20, total: 10, idle: 9, waiting: 2 }"} {
		old := i.Evidence[j].Message
		i.Evidence[j].Message = m
		if HistoricalRoute(i, "node") {
			t.Fatal(m)
		}
		i.Evidence[j].Message = old
	}
	i.Environment = "validation"
	if HistoricalRoute(i, "node") {
		t.Fatal("validation")
	}
}
