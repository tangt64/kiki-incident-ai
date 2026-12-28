package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestHostHistoryProof(t *testing.T) {
	h := &core.HostHistory{CPU: 5, Pipe: []int64{123}, Release: []int64{456}}
	now := time.Now().Unix()
	sample := func(x hostSample) causeSample {
		return causeSample{Boot: "one", UID: 1002, Bus: true, History: map[string]hostSample{"i": x}}
	}
	first := hostSample{At: now - 8, CPU: 5, RCU: 4, Timer: 10, CPUTime: 100, Clock: true, Released: true, Web: strings.Repeat("b", 64)}
	second := first
	second.At += 7
	second.RCU++
	second.Timer++
	second.CPUTime += 100
	for _, scenario := range []string{"ok", "no-progress", "reboot", "steal", "tamper", "web", "denied", "early", "clock", "different-cpu", "no-bus"} {
		y := second
		switch scenario {
		case "no-progress":
			y.RCU--
		case "steal":
			y.Steal = 55
		case "tamper":
			y.Web = ""
		case "web":
			y.Web = strings.Repeat("e", 64)
		case "denied":
			y.Released = false
		case "early":
			y.At = now - 7
		case "clock":
			y.Clock = false
		case "different-cpu":
			y.CPU = 1
		}
		a, b := sample(first), sample(y)
		if scenario == "reboot" {
			b.Boot = "two"
		}
		if scenario == "no-bus" {
			b.Bus = false
		}
		var rows []core.CauseReview
		for _, k := range []string{core.ClockHistory, core.RCUHistory, core.ReleaseHistory, core.PipeHistory} {
			rows = append(rows, core.CauseReview{Kind: k, Count: 1, Last: time.Now().Add(-48 * time.Hour)})
		}
		assessHistory(core.Incident{ID: "i"}, h, rows, a, b)
		ok := true
		for _, r := range rows {
			ok = ok && r.Verified
		}
		if ok != (scenario == "ok") {
			t.Fatal(scenario, rows)
		}
	}
}

func TestRouteHistoryProof(t *testing.T) {
	q := observedQuery{Kind: "latency", RouteSince: 100, At: 200}
	a := "boot:route:" + strings.Repeat("a", 64)
	if !strings.Contains(checkedObservation(q, a, a), "게시판") {
		t.Fatal("matching probes")
	}
	for _, x := range []string{"", "boot:route:abcd", "other" + a, a + "b", strings.Replace(a, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)} {
		if checkedObservation(q, a, x) != "" {
			t.Fatal(x)
		}
	}
	q.RouteSince = 0
	if checkedObservation(q, a, a) != "" {
		t.Fatal("unscoped proof")
	}
}
