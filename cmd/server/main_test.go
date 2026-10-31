package main

import (
	"fmt"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestAskContextIncludesNodeAndIncidentEvidence(t *testing.T) {
	s, err := core.Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterNode("rocky-lab-01", "192.168.1.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(strings.NewReader(`{"_HOSTNAME":"rocky-lab-01","UNIT":"nginx.service","PRIORITY":"3","MESSAGE":"nginx failed"}`), "journal", "rocky-lab-01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Correlate(); err != nil {
		t.Fatal(err)
	}
	context := askContext(s, "rocky-lab-01 상태는?")
	for _, expected := range []string{"rocky-lab-01", "192.168.1.10", "nginx failed", "ID=inc-", "정확한 미해결 장애 집계"} {
		if !strings.Contains(context, expected) {
			t.Fatalf("context missing %q", expected)
		}
	}
}

func TestCreateDemoFaultsForTenNodes(t *testing.T) {
	s, err := core.Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	hosts := make([]string, 10)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("rocky-lab-%02d", i+1)
	}
	events, created, err := createDemoFaults(s, hosts)
	if err != nil || events != 10 || created != 10 {
		t.Fatalf("first batch: events=%d created=%d err=%v", events, created, err)
	}
	for _, incident := range s.List() {
		if !incident.Demo || incident.Status != "open" || len(incident.Evidence) != 1 {
			t.Fatalf("invalid demo incident: %+v", incident)
		}
	}
	events, created, err = createDemoFaults(s, hosts)
	if err != nil || events != 10 || created != 0 {
		t.Fatalf("repeat batch: events=%d created=%d err=%v", events, created, err)
	}
}

func TestDemoScenariosGenerateIsolatedIncidentsAndRunbookPreviews(t *testing.T) {
	s, err := core.Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"normal", "critical", "runbook"} {
		if events, created, err := createDemoScenarioFaults(s, []string{"rocky-lab-01"}, scenario); err != nil || events != 1 || created != 1 {
			t.Fatalf("%s: events=%d created=%d err=%v", scenario, events, created, err)
		}
	}
	if _, _, err := createDemoScenarioFaults(s, []string{"rocky-lab-01"}, "other"); err == nil {
		t.Fatal("unknown scenario accepted")
	}
	var runbook core.Incident
	for _, incident := range s.List() {
		if !incident.Demo || incident.Host != "demo-rocky-lab-01" || len(incident.Evidence) != 1 {
			t.Fatalf("scenario escaped the demo host: %+v", incident)
		}
		if incident.DemoScenario == "runbook" {
			runbook = incident
		}
	}
	if runbook.ID == "" || len(s.List()) != 3 {
		t.Fatal("missing separate runbook scenario incident")
	}
	runbook, err = s.Diagnose(runbook.ID)
	if err != nil {
		t.Fatal(err)
	}
	service := &runbookService{store: s}
	for _, engine := range []string{"ansible", "opentofu", "shell"} {
		plan, err := service.incidentEnginePlan(runbook, engine)
		if err != nil || plan.Code == "" || plan.Executable {
			t.Fatalf("%s preview: %+v %v", engine, plan, err)
		}
		if engine == "opentofu" && (!strings.Contains(plan.Code, "allow_execution") || !strings.Contains(plan.Code, "target_host")) {
			t.Fatal("OpenTofu preview lacks an explicit test target and execution gate")
		}
		if err := service.manualExecutionEligible(runbook, plan, "check"); err == nil {
			t.Fatalf("%s demo preview allowed remote check", engine)
		}
	}
	for _, incident := range s.List() {
		if incident.Status == "open" {
			if _, err := s.Diagnose(incident.ID); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Approve(incident.ID, "검증 담당자"); err != nil {
			t.Fatal(err)
		}
		if resolved, err := s.RecoverDemo(incident.ID); err != nil || resolved.Status != "resolved" {
			t.Fatalf("%s recovery: %+v %v", incident.DemoScenario, resolved, err)
		}
	}
}

func TestTLSRequiredForExternalAddress(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8443", ":8443", "192.0.2.10:8443", "[::]:8443"} {
		if _, _, err := tlsConfig(addr, "", "", ""); err == nil {
			t.Fatalf("TLS not required for %s", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8088", "localhost:8088", "[::1]:8088"} {
		if _, _, err := tlsConfig(addr, "", "", ""); err != nil {
			t.Fatalf("loopback %s: %v", addr, err)
		}
	}
}

func TestTLSRejectsIncompleteConfiguration(t *testing.T) {
	if _, _, err := tlsConfig("0.0.0.0:8443", "/missing/cert.pem", "", ""); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, _, err := tlsConfig("0.0.0.0:8443", "", "/missing/key.pem", ""); err == nil {
		t.Fatal("missing certificate accepted")
	}
}
