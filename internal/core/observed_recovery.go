package core

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

var observedService = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)

// RecordObservedDiagnosis lets structured SSH checks explain a decision without
// requiring an LLM to turn a factual observation into an analyzed incident.
func (s *Store) RecordObservedDiagnosis(id string, d ResponseDecision) error {
	if (d.Source != "ssh-procfs" && d.Source != "metrics" && d.Source != "ssh-systemd" && d.Source != "ssh-podman") || d.CheckedAt.IsZero() || time.Since(d.CheckedAt) > 3*time.Minute || d.CheckedAt.After(time.Now().Add(time.Minute)) {
		return errors.New("current SSH diagnosis required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if v.Status == "resolved" || v.Demo || v.LastSeen.After(d.CheckedAt) || len(v.Evidence) != d.EvidenceCount {
			return errors.New("incident changed")
		}
		valid := false
		for _, n := range s.state.RegisteredNodes {
			if n.Host == v.Host && s.matchesNodeIDLocked(v.Host, v.NodeID) && n.Address == d.Address && d.Address != "" {
				valid = true
			}
		}
		if !valid {
			return errors.New("registered target required")
		}
		old := *v
		v.ResponseDecision = &d
		if v.Status == "open" {
			v.Status = "analyzed"
			v.Diagnosis = d.Reason
		}
		if d.Source == "ssh-procfs" || d.Source == "metrics" {
			v.Diagnosis = d.Reason
		}
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("incident not found")
}

// RecordServiceFailure links a current, structured systemd observation to the
// same host/unit key used by journal correlation. It never executes a command.
func (s *Store) RecordServiceFailure(host, unit string, evidence Evidence, measurements ...map[string]float64) (Incident, error) {
	if host == "" || !observedService.MatchString(unit) || evidence.Source != "systemd" || evidence.Time.IsZero() || time.Since(evidence.Time) > 3*time.Minute || evidence.Time.After(time.Now().Add(time.Minute)) {
		return Incident{}, errors.New("fresh systemd service observation required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.RemovedNodes[host] {
		return Incident{}, errors.New("node was removed")
	}
	evidence.Severity = "critical"
	if len(measurements) > 0 {
		evidence.MemoryPressure = measurements[0]["memory_percent"] >= 90
		evidence.RootDiskPressure = measurements[0]["disk_percent"] >= 90
	}
	key := host + "|" + unit
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.Key == key && v.NodeID == s.nodeIDLocked(host) && v.Status != "resolved" {
			v.Unit = unit
			v.LastSeen = evidence.Time
			recordObservation(v, evidence)
			if len(v.Evidence) > activeEvidenceLimit*2 {
				if err := s.compactEvidenceLocked(); err != nil {
					return Incident{}, err
				}
			}
			if err := s.save(); err != nil {
				return Incident{}, err
			}
			return *v, nil
		}
	}
	v := Incident{NodeID: s.nodeIDLocked(host), ID: newID("inc-"), Key: key, Title: "실패 서비스: " + host + " · " + unit, Host: host, Unit: unit, Status: "open", FirstSeen: evidence.Time, LastSeen: evidence.Time, Evidence: []Evidence{evidence}}
	s.state.Incidents = append(s.state.Incidents, v)
	if err := s.save(); err != nil {
		return Incident{}, err
	}
	return v, nil
}

// ReconcileObservedRecovery records independently observed recovery, not a
// successful repair execution. Callers must supply two matching SSH checks.
func (s *Store) ReconcileObservedRecovery(id string, d ResponseDecision) error {
	if d.Need != "unnecessary" || (d.Source != "ssh-systemd-revalidated" && d.Source != "ssh-podman-revalidated") || time.Since(d.CheckedAt) > time.Minute || d.CheckedAt.After(time.Now().Add(time.Minute)) {
		return errors.New("current two-check recovery observation required")
	}
	if (d.Source == "ssh-systemd-revalidated" && d.ServiceState != "active" && d.ServiceState != "inactive") || (d.Source == "ssh-podman-revalidated" && d.ServiceState != "running" && d.ServiceState != "exited") {
		return errors.New("positive runtime state required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if v.Status == "resolved" {
			return nil
		}
		if v.Demo || v.LastSeen.After(d.CheckedAt) || len(v.Evidence) != d.EvidenceCount {
			return errors.New("incident changed during verification")
		}
		if d.Source == "ssh-systemd-revalidated" && !observedService.MatchString(v.Unit) {
			return errors.New("service target required")
		}
		valid := false
		for _, n := range s.state.RegisteredNodes {
			if n.Host == v.Host && s.matchesNodeIDLocked(v.Host, v.NodeID) && n.Address == d.Address && d.Address != "" {
				valid = true
			}
		}
		if !valid {
			return errors.New("registered target changed")
		}
		old := *v
		now := time.Now().UTC()
		v.Status = "resolved"
		v.VerifiedAt = &now
		v.ResponseDecision = &d
		v.Feedback = append(append([]Feedback(nil), v.Feedback...), Feedback{At: now, Engineer: "KIKI 재검증 에이전트", Resolution: d.Reason + " · 복구 명령 실행 없이 실제 상태를 재확인했습니다. 애플리케이션 기능 검증과는 별개입니다.", Verified: true})
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("incident not found")
}

// Only a fully observed, stable healthy node closes the old aggregate alert.
func (s *Store) ReconcileMonitoringRecovery(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	checks := []NodeInspection{}
	for i := len(s.state.Inspections) - 1; i >= 0 && len(checks) < 2; i-- {
		if s.state.Inspections[i].Host == host {
			checks = append(checks, s.state.Inspections[i])
		}
	}
	if len(checks) != 2 || checks[0].At.Sub(checks[1].At) < 5*time.Second {
		return nil
	}
	for _, c := range checks {
		if c.Status != "normal" || !c.SystemdKnown || time.Since(c.At) > 3*time.Minute {
			return nil
		}
		for _, key := range []string{"cpu_percent", "memory_percent", "disk_percent", "up"} {
			v, ok := c.Metrics[key]
			if !ok || v < 0 || (key == "up" && v != 1) || (key != "up" && !(v < 85)) {
				return nil
			}
		}
	}
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.Host != host || v.Key != host+"|monitoring" || v.Status == "resolved" || v.LastSeen.After(checks[1].At) || strings.HasPrefix(host, "demo-") {
			continue
		}
		old := *v
		now := time.Now().UTC()
		v.Status = "resolved"
		v.VerifiedAt = &now
		v.Feedback = append(append([]Feedback(nil), v.Feedback...), Feedback{At: now, Engineer: "KIKI 재검증 에이전트", Resolution: "최근 두 감시 주기에서 systemd 실패 없음·CPU/메모리/디스크 85% 미만·메트릭 수집 정상 확인. 과거 노드 집계 경고를 정리했습니다.", Verified: true})
		if err := s.save(); err != nil {
			*v = old
			return err
		}
	}
	return nil
}

// Combine only identical observations without journal event IDs. Never discard a distinct cause.
func recordObservation(v *Incident, e Evidence) {
	if e.EventID == "" && !e.Time.IsZero() {
		for n := len(v.Evidence) - 1; n >= 0; n-- {
			old := v.Evidence[n]
			if old.EventID != "" || old.Time.After(e.Time) {
				continue
			}
			key := old
			key.Time = e.Time
			key.FirstObserved = ""
			key.RepeatCount = 0
			if key != e {
				continue
			}
			e.FirstObserved = old.FirstObserved
			if e.FirstObserved == "" {
				e.FirstObserved = old.Time.UTC().Format(time.RFC3339Nano)
			}
			e.RepeatCount = old.RepeatCount + 1
			rows := append([]Evidence(nil), v.Evidence...)
			rows[n] = e
			v.Evidence = rows
			return
		}
	}
	v.Evidence = append(v.Evidence, e)
}
