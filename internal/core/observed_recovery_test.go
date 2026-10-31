package core

import (
	"testing"
	"time"
)

func TestMonitoringRecoveryRequiresTwoFreshCompleteHealthyObservations(t *testing.T) {
	s, _ := Open(t.TempDir() + "/data.json")
	s.RegisterNode("node", "192.0.2.10")
	now := time.Now().UTC()
	i, _ := s.RecordMonitoringAlert("node", "critical", []Evidence{{Time: now.Add(-time.Minute), Source: "systemd", Message: "old failure"}})
	s.state.Incidents[0].LastSeen = now.Add(-30 * time.Second)
	healthy := NodeInspection{Host: "node", At: now.Add(-20 * time.Second), Status: "normal", SystemdKnown: true, Metrics: map[string]float64{"up": 1, "cpu_percent": 20, "memory_percent": 40, "disk_percent": 50}}
	s.SaveInspection(healthy)
	s.ReconcileMonitoringRecovery("node")
	v, _ := s.Get(i.ID)
	if v.Status == "resolved" {
		t.Fatal("single sample resolved")
	}
	unhealthy := healthy
	unhealthy.At = now.Add(-10 * time.Second)
	unhealthy.Status = "critical"
	s.SaveInspection(unhealthy)
	s.ReconcileMonitoringRecovery("node")
	v, _ = s.Get(i.ID)
	if v.Status == "resolved" {
		t.Fatal("critical sample resolved")
	}
	healthy.At = now.Add(-6 * time.Second)
	s.SaveInspection(healthy)
	healthy.At = now
	s.SaveInspection(healthy)
	s.ReconcileMonitoringRecovery("node")
	v, _ = s.Get(i.ID)
	if v.Status != "resolved" || v.VerifiedAt == nil || len(v.RunbookRuns) != 0 {
		t.Fatal("observed recovery missing or fake execution recorded")
	}
}

func TestServiceObservationValidationAndChangedTargetBlocksRecovery(t *testing.T) {
	s, _ := Open(t.TempDir() + "/data.json")
	s.RegisterNode("node", "192.0.2.10")
	e := Evidence{Time: time.Now().UTC(), Source: "systemd", Message: "app.service loaded failed failed"}
	if _, err := s.RecordServiceFailure("node", "app.service;reboot", e); err == nil {
		t.Fatal("unsafe unit accepted")
	}
	old := e
	old.Time = old.Time.Add(-time.Hour)
	if _, err := s.RecordServiceFailure("node", "app.service", old); err == nil {
		t.Fatal("stale evidence accepted")
	}
	i, _ := s.RecordServiceFailure("node", "app.service", e)
	d := ResponseDecision{Need: "unnecessary", Source: "ssh-systemd-revalidated", CheckedAt: time.Now().UTC(), Address: "192.0.2.11", EvidenceCount: 1, ServiceState: "active"}
	if err := s.ReconcileObservedRecovery(i.ID, d); err == nil {
		t.Fatal("different address resolved")
	}
	d.Address = "192.0.2.10"
	d.EvidenceCount = 0
	if err := s.ReconcileObservedRecovery(i.ID, d); err == nil {
		t.Fatal("changed evidence resolved")
	}
	d.EvidenceCount = 1
	if err := s.ReconcileObservedRecovery(i.ID, d); err != nil {
		t.Fatal(err)
	}
	v, _ := s.Get(i.ID)
	if v.Status != "resolved" || len(v.RunbookRuns) != 0 || len(v.Feedback) != 1 {
		t.Fatal(v)
	}
}
