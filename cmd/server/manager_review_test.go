package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestUserHistoryManagerGate(t *testing.T) {
	start := time.Now().Add(-11 * time.Second)
	i := core.Incident{ID: "p", Host: "www.terminal-lab.kr", Unit: "user@1002.service"}
	h := &core.HostHistory{User: i.Unit, Scoped: true}
	x := hostSample{At: start.Unix(), Invocation: strings.Repeat("a", 32), UserBus: true, Routes: strings.Repeat("d", 64), Timers: map[string]int64{"health": start.Unix() - 15}}
	a := causeSample{UID: 1002, Boot: "boot", Bus: true, History: map[string]hostSample{"p": x}}
	y := x
	y.At += 5
	b := a
	b.History = map[string]hostSample{"p": y}
	if _, ok := managerProof(i, h, a, b, start); !ok {
		t.Fatal("manager")
	}
	for _, mut := range []func(*causeSample){func(s *causeSample) { s.Bus = false }, func(s *causeSample) { s.UID++ }, func(s *causeSample) { s.Boot = "changed" }, func(s *causeSample) { s.History = a.History }} {
		c := b
		mut(&c)
		if _, ok := managerProof(i, h, a, c, start); ok {
			t.Fatal("bad proof")
		}
	}
	r := core.CauseReview{Domain: "health", Last: start.Add(-time.Hour)}
	if ok, _ := assessUserDomain(r, h, x, y); !ok {
		t.Fatal("missing timer")
	}
	r.Last = start
	if ok, _ := assessUserDomain(r, h, x, y); ok {
		t.Fatal("stale")
	}
	r.Domain = "stopped"
	if ok, _ := assessUserDomain(r, h, x, y); ok {
		t.Fatal("missing identity")
	}
	y.Retired = x.Routes
	x.Retired = x.Routes
	h.Stopped = []string{x.Routes}
	if ok, _ := assessUserDomain(r, h, x, y); !ok {
		t.Fatal("retirement")
	}
	y.Routes = ""
	if ok, _ := assessUserDomain(r, h, x, y); ok {
		t.Fatal("missing route")
	}
}

func TestUserHistoryRetiredApp(t *testing.T) {
	now := time.Now()
	cid := strings.Repeat("a", 64)
	h := &core.HostHistory{AppIDs: []string{cid}, Groups: map[string][]core.Evidence{"app": {{Time: now.Add(-4 * time.Hour), Container: cid}}}}
	r := core.CauseReview{Kind: "app", Domain: "perf", Count: 1, Last: now.Add(-3 * time.Hour)}
	times := [3]int64{now.Unix() - 16000, now.Unix() - 7200, now.Unix() - 7100}
	x := hostSample{At: now.Unix(), Invocation: "valid", UserBus: true, Generation: cid, Routes: cid, RetiredApps: map[string][3]int64{cid: times}}
	if ok, _ := assessUserDomain(r, h, x, x); !ok {
		t.Fatal("replacement")
	}
	for j := 0; j < 3; j++ {
		bad := times
		bad[j] = 0
		x.RetiredApps[cid] = bad
		if ok, _ := assessUserDomain(r, h, x, x); ok {
			t.Fatal("missing timeline", j)
		}
	}
	x.RetiredApps[cid] = times
	y := x
	y.Generation = strings.Repeat("c", 64)
	if ok, _ := assessUserDomain(r, h, x, y); ok {
		t.Fatal("concurrent change")
	}
}
