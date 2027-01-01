package core

import (
	"encoding/json"
	"sync/atomic"
	"time"
)

// 공개 모니터용 마지막 저장본이다. 복구 승인·실행은 항상 원본을 잠그고 다시 검사한다.
type monitorIndex struct {
	ptr atomic.Pointer[map[string]string]
	ops atomic.Pointer[operationsReadView]
}

// Only committed monitoring fields, never plans, evidence or approval inputs.
type AnalysisStat struct {
	Kind, State, ConfigVersion, Error string
	StartedAt, FinishedAt             time.Time
}
type operationsReadView struct {
	activity DemoActivity
	nodes    []NodeInspection
	stats    []AnalysisStat
}

func (s *Store) AnalysisStats() []AnalysisStat {
	if v := s.monitor.ops.Load(); v != nil {
		return append([]AnalysisStat(nil), v.stats...)
	}
	return nil
}

func (s *Store) MonitorJSON(id string) (string, bool) {
	idx := s.monitor.ptr.Load()
	if idx == nil {
		return "", false
	}
	body, ok := (*idx)[id]
	return body, ok
}

// 저장 성공 후 쓰기 잠금 안에서 한 세대 전체를 교체한다. 요청 경로에서 노드,
// SSH 정보, 장애 내역을 조회하지 않고 승인용 민감 필드를 직렬화하지 않는다.
func (s *Store) publishMonitorLocked() {
	next := make(map[string]string, len(s.state.ServiceProfiles))
	for _, p := range s.state.ServiceProfiles {
		profile := map[string]any{"id": p.ID, "version": p.Version, "observation_enabled": p.ObservationEnabled, "mode": p.Mode, "recovery": map[string]bool{"enabled": p.Recovery.Enabled}}
		view := map[string]any{"profile": profile}
		attempts := []map[string]any{}
		for j := len(s.state.ServiceObservations) - 1; j >= 0; j-- {
			o := &s.state.ServiceObservations[j]
			if o.ProfileID != p.ID || o.ProfileVersion != p.Version || o.Resource != p.Resource {
				continue
			}
			registered := false
			for _, n := range s.state.RegisteredNodes {
				if n.Host == p.Resource.Host && n.Address != "" && n.Address == o.Address {
					registered = true
					break
				}
			}
			if !registered || s.state.RemovedNodes[p.Resource.Host] || o.Error != "" || o.Stale {
				break
			}
			instance := o.RecoveryScopeID
			if instance == "" {
				instance = o.InstanceID
			}
			if instance == "" {
				instance = o.ContainerID
			}
			view["observation"] = map[string]any{"id": o.ID, "profile_id": p.ID, "profile_version": p.Version, "resource_key": o.ResourceKey, "instance_id": instance, "runtime_verified": o.RuntimeVerified, "state": o.State, "functional_state": o.FunctionalState, "completed_at": o.CompletedAt}
			for k := len(s.state.ServiceRecoveryGrants) - 1; k >= 0; k-- {
				g := &s.state.ServiceRecoveryGrants[k]
				if g.ProfileID != p.ID {
					continue
				}
				if g.ProfileVersion == p.Version && g.ResourceKey == o.ResourceKey && g.InstanceID == instance && g.Address == o.Address {
					view["grant"] = map[string]any{"id": g.ID, "expires_at": g.ExpiresAt, "revoked_at": g.RevokedAt}
				}
				break
			}
			for k := len(s.state.ServiceRecoveryAttempts) - 1; k >= 0; k-- {
				a := &s.state.ServiceRecoveryAttempts[k]
				if a.ProfileID != p.ID || a.ProfileVersion != p.Version || a.ResourceKey != o.ResourceKey || a.InstanceID != instance || a.Address != o.Address {
					continue
				}
				attempts = append(attempts, map[string]any{"profile_id": a.ProfileID, "profile_version": a.ProfileVersion, "resource_key": a.ResourceKey, "instance_id": a.InstanceID, "state": a.State, "at": a.At, "completed_at": a.CompletedAt, "command_succeeded": a.CommandSucceeded, "verification_ids": a.VerificationIDs})
				break
			}
			break
		}
		if b, err := json.Marshal(map[string]any{"view": view, "attempts": attempts}); err == nil {
			next[p.ID] = string(b)
		}
	}
	s.monitor.ptr.Store(&next)
	jobs := s.state.AnalysisJobs
	stats := make([]AnalysisStat, 0, min(500, len(jobs)))
	for i := len(jobs) - 1; i >= 0 && len(stats) < 500; i-- {
		j := &jobs[i]
		stats = append(stats, AnalysisStat{j.Kind, j.State, j.ConfigVersion, j.Error, j.StartedAt, j.FinishedAt})
	}
	s.monitor.ops.Store(&operationsReadView{nodes: s.watchLocked(), stats: stats, activity: s.demoActivityLocked()})
}
