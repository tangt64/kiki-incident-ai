package core

import (
	"errors"
	"reflect"
	"time"
)

func (s *Store) CloseObserved(n NodeStatus, batch map[string]Incident, notes map[string]string, start time.Time) error {
	return s.CloseLinkedObservations(n, batch, notes, nil, start)
}

// 종속 기록은 원본과 동일한 쓰기 잠금에서 원본의 최신성까지 확인한다.
func (s *Store) CloseLinkedObservations(n NodeStatus, batch map[string]Incident, notes, links map[string]string, start time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	valid := false
	for _, v := range s.state.RegisteredNodes {
		if v.Host == n.Host && v.ID == n.NodeID && n.NodeID != "" && v.Address == n.Address && n.Address != "" {
			valid = true
		}
	}
	if !valid || now.Sub(start) < time.Second || now.Sub(start) > time.Minute {
		return errors.New("검증 시각 또는 노드 불일치")
	}
	old := map[int]Incident{}
	eligible := map[string]bool{}
	for j, v := range s.state.Incidents {
		prev, ok := batch[v.ID]
		if !ok || v.Host != n.Host || v.NodeID != n.NodeID || v.Status != "open" && v.Status != "analyzed" || v.Demo || v.Resource != nil || v.Environment == "validation" || v.ClusterProvider != "" || v.SecurityRule != nil || len(v.RunbookRuns) != 0 || v.LastSeen.IsZero() || start.Sub(v.LastSeen) < 3*time.Minute || notes[v.ID] == "" {
			continue
		}
		prev.ResponseDecision = v.ResponseDecision
		if !reflect.DeepEqual(prev, v) {
			continue
		}
		old[j] = v
		eligible[v.ID] = true
	}
	for j, v := range old {
		if parent, linked := links[v.ID]; linked && (!eligible[parent] || links[parent] != "" || parent == v.ID) {
			delete(old, j)
			continue
		}
		v.Status = "resolved"
		v.VerifiedAt = &now
		v.AgentReview = &SessionReview{Action: "close", At: now, LastSeen: v.LastSeen, CheckedAt: start, Model: "verified-state-v1", Cause: v.Unit, Reason: "독립 점검 2회 · " + notes[v.ID]}
		if links[v.ID] != "" {
			v.AgentReview.Cause = "sshd.service"
		}
		if IsLatency(v) {
			v.AgentReview.Cause = "http-latency"
		}
		// 전체 근거가 같은 원인인 경우에만 최신 검증을 연결한다.
		if len(v.CauseChecks) == 1 && v.CauseChecks[0].Count == len(v.Evidence)+v.ArchivedEvidenceCount && v.CauseChecks[0].Last.Equal(v.LastSeen) {
			r := v.CauseChecks[0]
			switch r.Kind {
			case "Loki 조회 취소", "SSH 연결 종료", "SSH 인증 거부", "컨테이너 검사 실패", "사용자 하위 작업 실패", "HTTP 성공 응답 지연":
				r.Verified = true
				if IsLatency(v) {
					r.ClosedAt = &now
				}
				r.Note = notes[v.ID]
				v.CauseChecks = []CauseReview{r}
				v.CauseCheckedAt = now
			}
		}
		s.state.Incidents[j] = v
	}
	if len(old) == 0 {
		return errors.New("검증 이후 근거 변경")
	}
	if err := s.save(); err != nil {
		for j, i := range old {
			s.state.Incidents[j] = i
		}
		return err
	}
	return nil
}
