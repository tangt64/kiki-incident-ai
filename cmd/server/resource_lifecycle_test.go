package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"testing"
)

func TestNoLifecycleSSH(t *testing.T) {
	i := core.Incident{Host: "portal", Unit: "sshd.service", Resource: &core.ResourceOutcome{State: "deleted"}}
	s := &runbookService{}
	if d := s.assessResponse(context.Background(), i); d.Runbook != "none" || d.Source != "lifecycle-audit" {
		t.Fatal(d)
	}
	if _, e := remediationFor(i, s); e == nil || restartBarrier(i) == "" {
		t.Fatal("unsafe remediation")
	}
}
