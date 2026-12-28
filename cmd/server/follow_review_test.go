package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestUserHistoryFollowRequiresBoundPair(t *testing.T) {
	now := time.Now()
	for code := range followNotes {
		r := core.CauseReview{Domain: code, Kind: "child", Count: 1, Last: now.Add(-time.Hour * 2)}
		h := &core.HostHistory{Scoped: true, User: "user@1002.service", Groups: map[string][]core.Evidence{"child": {{Time: r.Last}}}, Follow: &core.FollowProbe{Code: code, Targets: map[string][]int64{"journal": {r.Last.UnixMicro()}}}}
		x := hostSample{UserBus: true, At: now.Unix() - 5, Invocation: "stable", Follow: map[string]string{code: strings.Repeat("a", 64)}}
		y := x
		y.At += 4
		if ok, _ := assessUserDomain(r, h, x, y); !ok {
			t.Fatal(code)
		}
		bad := y
		bad.Follow = map[string]string{code: strings.Repeat("b", 64)}
		if ok, _ := assessUserDomain(r, h, x, bad); ok {
			t.Fatal("changed proof", code)
		}
		bad = y
		bad.Follow = nil
		bad.Timers = map[string]int64{code: now.Unix() - 200}
		if ok, _ := assessUserDomain(r, h, x, bad); ok {
			t.Fatal("no direct check", code)
		}
		bad = y
		bad.At = x.At
		if ok, _ := assessUserDomain(r, h, x, bad); ok {
			t.Fatal("duplicate", code)
		}
		r.Count++
		if ok, _ := assessUserDomain(r, h, x, y); ok {
			t.Fatal("unverified row", code)
		}
		r.Count--
		h.Scoped = false
		if ok, _ := assessUserDomain(r, h, x, y); ok {
			t.Fatal("not scoped", code)
		}
	}
}

func TestUserHistoryReviewBudget(t *testing.T) {
	batch := map[string]*core.HostHistory{}
	if addHistory(batch, "too-large", &core.HostHistory{Source: strings.Repeat("x", historyLimit)}) || len(batch) != 0 {
		t.Fatal("overflow")
	}
	for _, id := range []string{"one", "two", "three"} {
		if !addHistory(batch, id, &core.HostHistory{}) {
			t.Fatal(id)
		}
	}
	if addHistory(batch, "later", &core.HostHistory{}) || batch["later"] != nil || len(batch) != 3 {
		t.Fatal("wait for next round")
	}
}
