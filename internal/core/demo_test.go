package core

import (
	"strings"
	"testing"
)

func TestDemoFaultDiagnosisApprovalRecovery(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	line := `{"_HOSTNAME":"demo-rocky-lab-01","UNIT":"incident-demo-fault.service","PRIORITY":"3","MESSAGE":"검증용 모의 장애가 발생했습니다"}`
	if _, err := s.Ingest(strings.NewReader(line), "demo", "demo-rocky-lab-01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Correlate(); err != nil {
		t.Fatal(err)
	}
	v := s.List()[0]
	if !v.Demo || v.Status != "open" {
		t.Fatalf("unexpected demo incident: %+v", v)
	}
	if _, err := s.RecoverDemo(v.ID); err == nil {
		t.Fatal("recovery before approval succeeded")
	}
	v, err = s.Diagnose(v.ID)
	if err != nil || !strings.Contains(v.Diagnosis, "모의") {
		t.Fatalf("demo diagnosis: %+v, %v", v, err)
	}
	if err := s.Approve(v.ID, "검증 담당자"); err != nil {
		t.Fatal(err)
	}
	if err := s.Learn(v.ID, "검증 담당자", "수동 완료", true); err == nil {
		t.Fatal("manual verified feedback bypassed demo recovery")
	}
	v, err = s.RecoverDemo(v.ID)
	if err != nil || v.Status != "resolved" || v.VerifiedAt == nil || len(v.Feedback) != 1 || !v.Feedback[0].Verified {
		t.Fatalf("demo recovery: %+v, %v", v, err)
	}
	if _, err := s.RecoverDemo(v.ID); err == nil {
		t.Fatal("repeated recovery succeeded")
	}
	if got := s.Nodes(); len(got) != 1 || got[0].ActiveIncidents != 0 {
		t.Fatalf("node status after recovery: %+v", got)
	}
	if reopened, err := Open(s.path); err != nil || reopened.List()[0].VerifiedAt == nil {
		t.Fatalf("verified state not persisted: %v", err)
	}
}

func TestDemoRecoveryRejectsOrdinaryIncident(t *testing.T) {
	s, err := Open(t.TempDir() + "/incidents.json")
	if err != nil {
		t.Fatal(err)
	}
	line := `{"_HOSTNAME":"node01","UNIT":"nginx.service","PRIORITY":"3","MESSAGE":"nginx failed"}`
	if _, err := s.Ingest(strings.NewReader(line), "journal", "node01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Correlate(); err != nil {
		t.Fatal(err)
	}
	v := s.List()[0]
	if _, err := s.Diagnose(v.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(v.ID, "검증 담당자"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecoverDemo(v.ID); err == nil {
		t.Fatal("ordinary incident recovered through demo endpoint")
	}
}
