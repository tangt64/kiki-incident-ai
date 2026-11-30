package core

import (
	"errors"
	"strings"
	"time"
)

const supplementalEvidenceLimit = 100

func mergeClusterEvidence(current, incoming []Evidence) ([]Evidence, bool) {
	seen := make(map[string]bool, len(current))
	for _, item := range current {
		seen[item.EventID] = true
	}
	merged := current
	changed := false
	for _, item := range incoming {
		if seen[item.EventID] {
			continue
		}
		if !changed {
			merged = append([]Evidence(nil), current...)
			changed = true
		}
		seen[item.EventID] = true
		merged = append(merged, item)
	}
	if len(merged) > supplementalEvidenceLimit {
		merged = merged[len(merged)-supplementalEvidenceLimit:]
	}
	return merged, changed
}

// Earlier versions mixed auxiliary observations into native node evidence.
// Move the remaining rows without treating their collection time as a node event.
func (s *Store) migrateClusterEvidence() error {
	dirty := false
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ClusterProvider != "" {
			continue
		}
		var native, auxiliary []Evidence
		var newestNative time.Time
		for _, row := range v.Evidence {
			if strings.HasPrefix(row.Source, "cluster-") {
				auxiliary = append(auxiliary, row)
			} else {
				native = append(native, row)
				if row.Time.After(newestNative) {
					newestNative = row.Time
				}
			}
		}
		if len(auxiliary) == 0 {
			continue
		}
		dirty = true
		observed := v.LastSeen
		v.ClusterEvidence, _ = mergeClusterEvidence(v.ClusterEvidence, auxiliary)
		v.ClusterEvidenceVersion++
		if v.ClusterObservedAt == nil {
			v.ClusterObservedAt = &observed
		}
		v.Evidence, v.LastSeen = native, newestNative
	}
	if dirty {
		return s.save()
	}
	return nil
}

// VerifyMuseumRecovery links an approved execution and its observed recovery
// as one write, keeping concurrent or stale observations out of verified knowledge.
func (s *Store) VerifyMuseumRecovery(expected Incident, target RegisteredNode, jobID, actor, note string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != expected.ID {
			continue
		}
		for _, run := range v.RunbookRuns {
			if run.Runbook == "museum:"+jobID && v.Status == "resolved" {
				return nil
			}
		}
		if v.Status == "resolved" || v.Demo || v.SecurityRule != nil || v.Host != expected.Host ||
			v.Unit != expected.Unit || v.NodeID != expected.NodeID || !v.LastSeen.Equal(expected.LastSeen) ||
			s.state.RemovedNodes[v.Host] || v.NodeID != "" && s.nodeIDLocked(v.Host) != v.NodeID {
			return errors.New("Incident 또는 대상이 바뀌어 최신 근거를 다시 확인해야 합니다")
		}
		addressCurrent := false
		for _, n := range s.state.RegisteredNodes {
			if n.Host == v.Host && n.ID == target.ID && n.Address == target.Address && target.Address != "" {
				addressCurrent = true
				break
			}
		}
		if !addressCurrent {
			return errors.New("작업 대상의 등록 주소가 바뀌었습니다")
		}
		old := *v
		v.Status, v.VerifiedAt = "resolved", &at
		v.RunbookRuns = append(append([]RunbookRun(nil), v.RunbookRuns...), RunbookRun{At: at, Mode: "execute", Runbook: "museum:" + jobID, Target: v.Host, Output: note})
		v.Feedback = append(append([]Feedback(nil), v.Feedback...), Feedback{At: at, Engineer: actor, Resolution: note, Verified: true})
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("Incident를 찾을 수 없습니다")
}

// RecordClusterEvidence saves an explicitly selected observation. A cluster
// incident has a synthetic host and no executable service unit.
func (s *Store) RecordClusterEvidence(id, provider, clusterID, scope, title string, evidence []Evidence, at time.Time) (Incident, error) {
	if len(evidence) == 0 {
		return Incident{}, errors.New("기록할 클러스터 관측 근거가 없습니다")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	host := "cloud-" + clusterID
	key := host + "|" + provider + "|" + scope
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if id != "" && v.ID != id || id == "" && (v.Key != key || v.Status == "resolved") {
			continue
		}
		if v.Status == "resolved" || v.Demo || v.SecurityRule != nil {
			return Incident{}, errors.New("진행 중인 일반 Incident만 클러스터 근거를 연결할 수 있습니다")
		}
		if v.ClusterProvider != "" && v.Key != key {
			return Incident{}, errors.New("기존 클러스터 Incident의 자원 범위와 일치하지 않습니다")
		}
		old := *v
		var changed bool
		if v.ClusterProvider != "" {
			v.Evidence, changed = mergeClusterEvidence(v.Evidence, evidence)
			if changed && v.LastSeen.Before(at) {
				v.LastSeen = at
			}
		} else {
			v.ClusterEvidence, changed = mergeClusterEvidence(v.ClusterEvidence, evidence)
		}
		if changed {
			v.ClusterEvidenceVersion++
		}
		if v.ClusterObservedAt == nil || v.ClusterObservedAt.Before(at) {
			v.ClusterObservedAt = &at
		}
		if err := s.save(); err != nil {
			*v = old
			return Incident{}, err
		}
		return *v, nil
	}
	if id != "" {
		return Incident{}, errors.New("Incident를 찾을 수 없습니다")
	}
	evidence, _ = mergeClusterEvidence(nil, evidence)
	v := Incident{ID: newID("inc-"), Key: key, Host: host, Title: title, Status: "open", FirstSeen: at, LastSeen: at, Evidence: evidence, ClusterProvider: provider, ClusterScope: scope, ClusterObservedAt: &at, ClusterEvidenceVersion: 1}
	s.state.Incidents = append(s.state.Incidents, v)
	if err := s.save(); err != nil {
		s.state.Incidents = s.state.Incidents[:len(s.state.Incidents)-1]
		return Incident{}, err
	}
	return v, nil
}
