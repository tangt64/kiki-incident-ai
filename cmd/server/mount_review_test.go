package main

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestMountReview(t *testing.T) {
	now := time.Now().Unix()
	a := causeSample{UID: 1002, Boot: "test", MountImage: strings.Repeat("e", 64), MountSince: now - 200, MountLatest: now - 50}
	for _, tc := range []string{"ok", "boot", "image", "lapse", "late", "short", "different"} {
		b := a
		i := core.Incident{Host: "host", Key: "host|ssh-journal:server"}
		switch tc {
		case "boot":
			b.Boot = "other"
		case "image":
			b.MountImage = ""
		case "lapse":
			a1 := b.MountLatest
			b.MountLatest = a1 - 300
		case "late":
			b.MountLatest = now + 10
		case "short":
			b.MountSince = now - 70
		case "different":
			i.Key = "host|other"
		}
		rows := []core.CauseReview{{Kind: core.CgroupMountCause, Last: time.Now().Add(-time.Hour)}, {Kind: "커널 시계·RCU 지연", Last: time.Now().Add(-time.Hour)}}
		assessCauses(i, rows, a, b)
		if rows[0].Verified != (tc == "ok") || rows[1].Verified {
			t.Fatal(tc)
		}
	}
}
