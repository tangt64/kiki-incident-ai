package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestScopeChecks(t *testing.T) {
	id := strings.Repeat("a", 64)
	i := core.Incident{Unit: "libpod-conmon-" + id + ".scope"}
	a := causeSample{UID: 1002, Boot: "one", Scopes: []string{id}, Fresh: true, Sent: 1, Latest: 1, Rings: true, Bus: true, Quiet: true}
	b := a
	b.Sent++
	b.Latest++
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"same", true}, {"stalled", false}, {"boot", false}, {"unhealthy", false}, {"other", false}} {
		v := b
		switch tc.name {
		case "stalled":
			v.Sent = 1
		case "boot":
			v.Boot = "two"
		case "unhealthy":
			v.Rings = false
		case "other":
			v.Scopes = nil
		}
		rows := []core.CauseReview{{Kind: "Loki 링 오류", Last: time.Now().Add(-time.Hour)}, {Kind: "추가 확인", Last: time.Now().Add(-time.Hour)}}
		assessCauses(i, rows, a, v)
		if rows[0].Verified != tc.ok || rows[1].Verified {
			t.Fatal(tc.name)
		}
	}
}
