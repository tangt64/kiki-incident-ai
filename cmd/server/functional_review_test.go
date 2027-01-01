package main

import (
	"kiki-incident-ai/internal/core"
	"testing"
	"time"
)

func TestFunctionCoverage(t *testing.T) {
	i := core.Incident{Unit: "podman-restart.service", Evidence: []core.Evidence{{Source: "ssh-journal:node", Severity: "error", Message: "level=info ts=2026-12-17T00:01:00Z msg=checkpoint"}}}
	if !proofCovers(i) {
		t.Fatal("routine stderr")
	}
	i.Evidence[0].Message += " error=timeout"
	if proofCovers(i) {
		t.Fatal("real error")
	}
	i.Unit = "rsyslog.service"
	i.Evidence[0].Message = "message too long (16265)"
	i.LastSeen = time.Now()
	if proofCovers(i) {
		t.Fatal("recent truncation")
	}
	i.Unit = "systemd-coredump@1-123-0.service"
	if proofCovers(i) {
		t.Fatal("unrelated dump")
	}
	i.Unit = "user@1002.service"
	i.Evidence[0].Message = "[migration] observation deferred abcd"
	if proofCovers(i) {
		t.Fatal("ongoing user signal")
	}
	i.LastSeen = time.Now().Add(-time.Hour)
	if proofCovers(i) {
		t.Fatal("silence alone cannot resolve migration")
	}
	i.Evidence[0].Message = "status: 500,"
	if proofCovers(i) {
		t.Fatal("http failure")
	}
}
func TestOldSocketDisconnect(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	i := core.Incident{Unit: "user@12.service", LastSeen: old, Evidence: []core.Evidence{{Time: old, Source: "ssh-journal:host", Process: "pasta", Severity: "warning", Message: "Flow 2 (TCP connection): shutdown() failed"}}}
	if !proofCovers(i) {
		t.Fatal("historical socket warning")
	}
	i.Evidence[0].Time = time.Now().Add(-20 * time.Minute)
	if proofCovers(i) {
		t.Fatal("recent warning")
	}
	i.Evidence[0].Time = old
	i.Evidence[0].Message = "TCP timeout"
	if proofCovers(i) {
		t.Fatal("unknown warning")
	}
}
