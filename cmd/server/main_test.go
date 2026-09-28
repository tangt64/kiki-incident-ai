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
