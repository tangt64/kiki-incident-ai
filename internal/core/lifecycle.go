package core

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// A resource generation is never identified by its display name or IP.
type ResourceIdentity struct {
	Provider   string
	Scope      string
	UID        string
	Generation string
}
type ResourceOutcome struct {
	Resource    ResourceIdentity
	Name        string
	State       string
	Failure     string
	FailedAt    time.Time
	Request     string
	Audit       ResourceIdentity
	Actor       string
	AuditID     string
	Requested   time.Time
	Completed   time.Time
	Confirmed   bool
	Observed    time.Time
	Deleted     time.Time
	DeleteEvent string
}

var resourceField = regexp.MustCompile("^[A-Za-z0-9_.:@/-]{1,160}$")

func (v ResourceOutcome) Valid(now time.Time) bool {
	switch v.Resource.Provider {
	case "openstack", "linux", "kubernetes", "container":
	default:
		return false
	}
	for _, s := range []string{v.Resource.Scope, v.Resource.UID, v.Resource.Generation, v.Request, v.Name, v.Failure} {
		if !resourceField.MatchString(s) {
			return false
		}
	}
	switch v.State {
	case "created", "running", "stopped", "deleted", "recreated", "unknown":
	default:
		return false
	}
	return !v.FailedAt.IsZero() && !v.Observed.Before(v.FailedAt) && !v.Observed.After(now) && now.Sub(v.Observed) < 5*time.Minute
}
func (v ResourceOutcome) Intentional(now time.Time) bool {
	return v.Valid(now) && v.State == "deleted" && v.Confirmed && v.Audit == v.Resource && resourceField.MatchString(v.Actor) && resourceField.MatchString(v.AuditID) && resourceField.MatchString(v.DeleteEvent) && v.DeleteEvent != v.AuditID && v.Requested.After(v.FailedAt) && !v.Deleted.Before(v.Requested) && !v.Completed.Before(v.Deleted) && !v.Observed.Before(v.Completed) && v.Completed.Sub(v.Requested) < 24*time.Hour
}

// ReconcileResource only updates a dedicated case, never its source node's shared incident.
func (s *Store) ReconcileResource(n NodeStatus, v ResourceOutcome) (Incident, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if !v.Valid(now) || n.NodeID == "" || s.nodeIDLocked(n.Host) != n.NodeID {
		return Incident{}, false, errors.New("자원 또는 노드 세대 불일치")
	}
	found := false
	for _, node := range s.state.RegisteredNodes {
		if node.Host == n.Host && node.Address == n.Address {
			found = true
		}
	}
	if !found {
		return Incident{}, false, errors.New("노드 변경")
	}
	r := v.Resource
	key := fmt.Sprintf("resource|%s|%s|%s|%s|%s|%s", n.NodeID, r.Provider, r.Scope, r.UID, r.Generation, v.Request)
	index := -1
	for j, i := range s.state.Incidents {
		if i.Key == key && i.Host == n.Host && i.NodeID == n.NodeID {
			index = j
			break
		}
	}
	closeCase := v.Intentional(now)
	i := Incident{ID: newID("inc-"), Key: key, Host: n.Host, NodeID: n.NodeID, Title: fmt.Sprintf("%s · %s · %s", r.Provider, v.Name, v.Failure), Unit: "resource." + r.Provider, Status: "open", FirstSeen: v.FailedAt, LastSeen: v.FailedAt, Evidence: []Evidence{{Source: "resource-event", Time: v.FailedAt, Message: fmt.Sprintf("%s · %s · %s · %s", r.UID, v.Request, v.Name, v.Failure), Severity: "error"}}}
	if index >= 0 {
		i = s.state.Incidents[index]
		if i.Resource == nil || i.Resource.Resource != r || i.Resource.Request != v.Request || !i.LastSeen.Equal(v.FailedAt) || i.Resource.Failure != v.Failure || i.Status == "resolved" || len(i.RunbookRuns) > 0 || len(i.Evidence) != 1 || !v.Observed.After(i.Resource.Observed) || (!closeCase && i.Resource.State == v.State) {
			return i, false, nil
		}
	}
	i.Resource = &v
	if closeCase {
		reason := fmt.Sprintf("의도된 삭제 · %s · %s · 감사 %s 및 삭제 이벤트 %s 교차 검증. 삭제 전 장애 이력 보존, 복구 실행 없음.", r.Provider, v.Failure, v.AuditID, v.DeleteEvent)
		i.Status = "resolved"
		i.VerifiedAt = &now
		i.Diagnosis = reason
		i.ResponseDecision = &ResponseDecision{Source: "lifecycle-audit", Need: "unnecessary", CheckedAt: now, Reason: reason, NextAction: "종결 이력 확인", Address: n.Address, EvidenceCount: len(i.Evidence)}
		i.Feedback = append(append([]Feedback(nil), i.Feedback...), Feedback{At: now, Engineer: "오토파일럿 자원 감사", Verified: true, Resolution: reason + " 동일 이름 재생성 시 고유 ID와 세대를 다시 확인하세요."})
	}
	original := s.state.Incidents
	s.state.Incidents = append([]Incident(nil), original...)
	if index < 0 {
		s.state.Incidents = append(s.state.Incidents, i)
	} else {
		s.state.Incidents[index] = i
	}
	if err := s.save(); err != nil {
		s.state.Incidents = original
		return Incident{}, false, err
	}
	return i, true, nil
}
