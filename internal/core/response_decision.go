package core

import (
	"os"
	"time"
)

type ResponseDecision struct {
	Need          string    `json:"need"`
	Runbook       string    `json:"runbook"`
	Reason        string    `json:"reason"`
	NextAction    string    `json:"next_action"`
	Source        string    `json:"source"`
	CheckedAt     time.Time `json:"checked_at,omitempty"`
	Address       string    `json:"address,omitempty"`
	ServiceState  string    `json:"service_state,omitempty"`
	EvidenceCount int       `json:"evidence_count"`
}

// Decisions are grounded in structured observations, never inferred from LLM prose.
func (s *Store) effectiveResponseDecision(v Incident) *ResponseDecision {
	d := ResponseDecision{Need: "investigate", Runbook: "inspect", Reason: "현재 서비스 상태를 확인하지 못했습니다. 로그만으로 복구 실행 필요 여부를 확정할 수 없습니다.", NextAction: "읽기 전용 상태·journal 점검 후 재진단", Source: "rules"}
	if v.Status == "open" {
		d.Need = "pending"
		d.Reason = "진단 전입니다. 복구 실행 필요 여부를 먼저 확인하세요."
		d.NextAction = "Incident 진단"
		return &d
	}
	if v.Status == "resolved" {
		d.Need = "unnecessary"
		d.Runbook = "none"
		d.Reason = "처리 완료된 Incident입니다. 추가 복구 실행은 필요하지 않습니다."
		d.NextAction = "해결 이력 확인"
		return &d
	}
	if v.ClusterProvider != "" {
		d.Runbook = "none"
		d.Reason = "클러스터 API에서 수집한 읽기 전용 진단입니다."
		d.NextAction = "클러스터 근거와 권한 범위를 확인하세요."
		return &d
	}
	if v.Demo {
		d.Need = "unnecessary"
		d.Runbook = "preview"
		d.Reason = "모의 기록이므로 실제 노드 복구 실행은 필요하지 않습니다."
		d.NextAction = "모의 대응안·복구 시연"
		return &d
	}
	if v.ResponseDecision == nil {
		return &d
	}
	d = *v.ResponseDecision
	validAddress := false
	for _, node := range s.state.RegisteredNodes {
		if node.Host == v.Host && s.matchesNodeIDLocked(v.Host, v.NodeID) && node.Address == d.Address && d.Address != "" {
			validAddress = true
			break
		}
	}
	addressChanged := !validAddress && (d.Address != "" || d.Need != "investigate")
	if d.CheckedAt.IsZero() || time.Since(d.CheckedAt) > 15*time.Minute || d.CheckedAt.After(time.Now().Add(time.Minute)) || v.LastSeen.After(d.CheckedAt) || len(v.Evidence) != d.EvidenceCount || addressChanged {
		d.Need = "investigate"
		d.Runbook = "inspect"
		d.Reason = "점검 후 시간이 지났거나 근거·대상 주소가 변경됐습니다. 이전 판단으로 복구를 실행하지 마세요."
		d.NextAction = "현재 서비스 상태 재진단"
	}
	return &d
}

func (s *Store) SetResponseDecision(id string, d ResponseDecision) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		old := v.ResponseDecision
		copy := d
		v.ResponseDecision = &copy
		if err := s.save(); err != nil {
			v.ResponseDecision = old
			return Incident{}, err
		}
		result := *v
		result.ResponseDecision = s.effectiveResponseDecision(result)
		return result, nil
	}
	return Incident{}, os.ErrNotExist
}
