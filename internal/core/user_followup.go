package core

import (
	"fmt"
	"strings"
	"time"
)

// 판단 범위는 사용자 관리자 자체다. 별도 책임 범위의 경고에는 검증 성공을 복사하지 않는다.
type ManagerProof struct {
	Invocation           string
	FollowCode, FollowID string
	Started, Finished    int64
}

func (s *Store) checkedUser(n NodeStatus, i Incident, rows []CauseReview, start time.Time, p ManagerProof) *HostHistory {
	if !userScope(i) || len(rows) == 0 || len(p.Invocation) != 32 || strings.Trim(p.Invocation, "0123456789abcdef") != "" || p.Started < start.Unix()-1 || p.Finished-p.Started < 4 || p.Finished > time.Now().Unix() || time.Since(start) > time.Minute || i.LastSeen.After(start) || len(i.TaskRefs) > 0 {
		return nil
	}
	actual, h, err := s.ReviewEvidence(i)
	if err != nil || h == nil || !h.Scoped || len(actual) != len(rows) || h.Source != "ssh-journal:"+n.Address {
		return nil
	}
	for j, r := range rows {
		a := actual[j]
		if r.Kind != a.Kind || r.Domain != a.Domain || r.Count != a.Count || !r.Last.Equal(a.Last) || r.FollowUp != "" {
			return nil
		}
		if r.Domain == "" && !knownManagerSignal(r.Kind) {
			return nil
		}
		if r.Verified {
			if followDomain(r.Domain) && (p.FollowCode != r.Domain || !containerUID.MatchString(p.FollowID)) {
				return nil
			}
			if (r.Domain == "perf" || r.Domain == "unavailable" || followDomain(r.Domain)) && (i.Unit != "" || start.Sub(r.Last) < time.Hour) {
				return nil
			}
			if start.Sub(r.Last) < 15*time.Minute || r.Kind == UserBusHistory && start.Sub(r.Last) < time.Hour {
				return nil
			}
			if r.Domain != "" && !verifiableDomain(r.Domain) {
				return nil
			}
		} else if r.Domain == "" || r.Domain == "bus" || i.Unit == "" {
			return nil
		}
	}
	return h
}
func verifiableDomain(code string) bool {
	if followDomain(code) {
		return true
	}
	switch code {
	case "perf", "unavailable", "migration", "pgbackup", "retention":
		return true
	case "proxy", "backend", "deploy", "verify", "health", "missions", "expire", "play", "capo", "scratch", "nginx", "bus", "stopped", "guard", "backup":
		return true
	}
	return false
}

// 근거와 연관 관계를 한 번의 상태 저장으로 확정한다. 하위 장애에는 실행 가능한 서비스명을 넣지 않는다.
func finishUser(v *Incident, h *HostHistory, now, start time.Time, existing map[string]bool) ([]Incident, bool) {
	var children []Incident
	for _, r := range v.CauseChecks {
		if r.Verified {
			continue
		}
		if existing[userKey(*v, r.Domain)+"\x00"+v.NodeID] {
			return nil, false
		}
	}
	for j, r := range v.CauseChecks {
		if r.Verified {
			continue
		}
		es := h.Groups[r.Kind]
		key := userKey(*v, r.Domain)
		child := Incident{ID: newID("inc-"), NodeID: v.NodeID, Host: v.Host, Key: key, Title: r.Kind + " · " + v.Host, Status: "open", Evidence: es, FirstSeen: es[0].Time, LastSeen: r.Last, Related: []string{v.ID}}
		child.UserSignalSource = h.Source
		v.CauseChecks[j].FollowUp = child.ID
		v.CauseChecks[j].Note = r.Note + " · 별도 추적 " + child.ID
		v.Related = append(append([]string(nil), v.Related...), child.ID)
		existing[key+"\x00"+v.NodeID] = true
		children = append(children, child)
	}
	v.Status = "resolved"
	v.VerifiedAt = &now
	reason := fmt.Sprintf("사용자 관리자 실행 상태·버스·운영 응답 2회 확인 · 원인 %d종 검증, %d종 별도 미해결 추적 · 보관 근거 유지", len(v.CauseChecks)-len(children), len(children))
	v.AgentReview = &SessionReview{Action: "close", Model: "cause-verifier", At: now, LastSeen: v.LastSeen, CheckedAt: start, Cause: "user-manager", Reason: reason}
	return children, true
}
