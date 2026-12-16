package main

import (
	"context"
	"errors"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceResponseDecisionDistinguishesRepairAndInvestigation(t *testing.T) {
	incident := core.Incident{Status: "analyzed", Host: "node", Unit: "example.service", Evidence: []core.Evidence{{Message: "service failed"}}}
	for _, tc := range []struct {
		name, active, result, kind, need string
		err                              error
	}{
		{"failed", "failed", "exit-code", "simple", "required", nil},
		{"healthy", "active", "success", "simple", "unnecessary", nil},
		{"completed oneshot", "inactive", "success", "oneshot", "unnecessary", nil},
		{"stopped ordinary service", "inactive", "success", "simple", "investigate", nil},
		{"ssh failure", "", "", "", "investigate", errors.New("timeout")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := assessServiceResponse(incident, "192.0.2.10", map[string]string{"LoadState": "loaded", "ActiveState": tc.active, "Result": tc.result, "Type": tc.kind}, tc.err)
			if d.Need != tc.need {
				t.Fatalf("%+v", d)
			}
		})
	}
	incident.Evidence[0].Message = "disk full"
	if d := assessServiceResponse(incident, "192.0.2.10", map[string]string{"LoadState": "loaded", "ActiveState": "active", "Result": "success"}, nil); d.Need != "investigate" {
		t.Fatal("healthy service incorrectly dismisses disk incident")
	}
}

func TestDiagnosisReadsServiceWithoutMutatingIt(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("node", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	creds, err := openSSHCredentials(filepath.Join(dir, "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = creds.save("node", sshCredential{User: "lab"}); err != nil {
		t.Fatal(err)
	}
	svc := newRunbookService(store)
	svc.credentials = creds
	called := false
	svc.taskRemote = func(_ context.Context, address string, _ sshCredential, args ...string) ([]byte, error) {
		called = true
		if address != "192.0.2.10" || strings.Join(args, " ") != "systemctl show example.service --property=LoadState,ActiveState,Result,Type,ExecMainStatus,ExecMainStartTimestampMonotonic --no-pager" {
			t.Fatalf("unexpected remote command %v", args)
		}
		return []byte("LoadState=loaded\nActiveState=active\nResult=success\nType=simple\n"), nil
	}
	v := core.Incident{Host: "node", Unit: "example.service", Status: "analyzed", LastSeen: time.Now(), Evidence: []core.Evidence{{Message: "failed"}}}
	d := svc.assessResponse(context.Background(), v)
	if !called || d.Need != "unnecessary" {
		t.Fatalf("%+v", d)
	}
	v.ResponseDecision = &d
	plan, err := remediationFor(v, svc)
	if err != nil || plan.RepairPlaybook != "" || plan.Executable {
		t.Fatalf("unneeded repair generated %+v %v", plan, err)
	}
	if err = svc.manualExecutionEligible(v, incidentEnginePlan{}, "execute"); err == nil {
		t.Fatal("unnecessary repair accepted")
	}
}
