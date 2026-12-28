package core

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

type RuntimeObservation struct {
	At       time.Time `json:"at,omitempty"`
	SignalAt time.Time `json:"signal_at,omitempty"`
	Summary  string    `json:"summary,omitempty"`
}
type SessionReview struct {
	At          time.Time `json:"at,omitempty"`
	LastSeen    time.Time `json:"last_seen,omitempty"`
	Action      string    `json:"action,omitempty"`
	Cause       string    `json:"cause,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Model       string    `json:"model,omitempty"`
	Boot        int64     `json:"boot,omitempty"`
	AuthOK      bool      `json:"auth_ok,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

const SessionQuiet = 30 * 24 * time.Hour

var transientScope = regexp.MustCompile("^session-[0-9]+[.]scope$")

func SessionClass(i Incident) string {
	if !transientScope.MatchString(i.Unit) || len(i.Evidence) == 0 {
		return ""
	}
	kind := ""
	for _, e := range i.Evidence {
		m := strings.TrimSpace(e.Message)
		next := ""
		switch {
		case strings.Contains(m, " : a password is required ;") && strings.Contains(m, "COMMAND="):
			next = "sudo"
		case strings.HasPrefix(m, "error: unix_listener: cannot bind to path ") && strings.Contains(m, "Address already in use"):
			next = "socket"
		default:
			return ""
		}
		if kind != "" && kind != next {
			return ""
		}
		kind = next
	}
	return kind
}

func (s *Store) quietLocked(i Incident, now time.Time) bool {
	kind := SessionClass(i)
	if kind == "" || i.LastSeen.IsZero() || now.Sub(i.LastSeen) < SessionQuiet {
		return false
	}
	for _, v := range s.state.Incidents {
		if v.Host != i.Host || v.NodeID != i.NodeID {
			continue
		}
		for _, e := range v.Evidence {
			if now.Sub(e.Time) >= SessionQuiet {
				continue
			}
			if kind == "sudo" && strings.Contains(e.Message, "a password is required") || kind == "socket" && strings.Contains(e.Message, "unix_listener: cannot bind") {
				return false
			}
		}
	}
	return true
}
func (s *Store) SessionQuietNow(i Incident) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.quietLocked(i, time.Now())
}

// Capture the first available runtime sample for each incident in a single node transaction.
func (s *Store) CaptureObservations(items []Incident, address string, samples map[string]RuntimeObservation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	originals := map[*Incident]Incident{}
	for _, i := range items {
		obs, ok := samples[i.ID]
		if !ok {
			continue
		}
		for j := range s.state.Incidents {
			v := &s.state.Incidents[j]
			if v.ID != i.ID || v.Observation != nil {
				continue
			}
			old := *v
			if err := s.observationLocked(i, address, &obs, nil); err == nil {
				originals[v] = old
			}
			break
		}
	}
	if len(originals) == 0 {
		return nil
	}
	if err := s.save(); err != nil {
		for v, old := range originals {
			*v = old
		}
		return err
	}
	return nil
}

func (s *Store) SaveSessionReview(i Incident, address string, review SessionReview) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for j := range s.state.Incidents {
		v := &s.state.Incidents[j]
		if v.ID != i.ID {
			continue
		}
		old := *v
		if err := s.observationLocked(i, address, nil, &review); err != nil {
			return err
		}
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("unknown incident")
}

func (s *Store) observationLocked(i Incident, address string, obs *RuntimeObservation, review *SessionReview) error {
	now := time.Now().UTC()
	invalid := errors.New("observation stale or outside scope")
	if i.Demo || i.ClusterProvider != "" || i.SecurityRule != nil || i.NodeID == "" || !s.matchesNodeIDLocked(i.Host, i.NodeID) || address == "" {
		return invalid
	}
	valid := false
	for _, n := range s.state.RegisteredNodes {
		if n.Host == i.Host && n.Address == address {
			valid = true
		}
	}
	if !valid {
		return invalid
	}
	for j := range s.state.Incidents {
		v := &s.state.Incidents[j]
		if v.ID != i.ID {
			continue
		}
		if v.Host != i.Host || v.Unit != i.Unit || v.NodeID != i.NodeID || v.Status == "resolved" || v.Status != i.Status || !v.LastSeen.Equal(i.LastSeen) || len(v.Evidence) != len(i.Evidence) || len(v.RunbookRuns) != len(i.RunbookRuns) || v.SecurityRule != nil || v.ClusterProvider != "" || v.Demo {
			return invalid
		}
		if review != nil {
			r := *review
			if r.At.After(now) || now.Sub(r.At) > time.Minute || !r.LastSeen.Equal(v.LastSeen) || r.Model == "" || r.Cause == "" || r.Reason == "" {
				return invalid
			}
			switch r.Action {
			case "close", "archive":
				if v.Status != "open" && v.Status != "analyzed" || len(v.RunbookRuns) != 0 || !s.quietLocked(*v, now) {
					return invalid
				}
				if r.Boot <= v.LastSeen.Unix() || r.Boot > now.Unix() || r.CheckedAt.After(now) || now.Sub(r.CheckedAt) > 2*time.Minute || v.Observation == nil {
					return invalid
				}
				if r.Action == "archive" && SessionClass(*v) != "socket" {
					return invalid
				}
				if r.Action == "close" {
					if SessionClass(*v) != "sudo" || !r.AuthOK {
						return invalid
					}
					v.Status = "resolved"
					v.VerifiedAt = &now
				}
			case "hold":
			default:
				return invalid
			}
			v.AgentReview = &r
			if r.Action != "hold" || v.Diagnosis == "" {
				v.Diagnosis = r.Reason
			}
		}
		if obs != nil && v.Observation == nil {
			copy := *obs
			v.Observation = &copy
		}
		return nil
	}
	return invalid
}

// IsPAMReleaseFailure recognizes only unmixed records. This is never proof of recovery.
func IsPAMReleaseFailure(i Incident) bool {
	if i.Demo || i.NodeID == "" || i.SecurityRule != nil || i.ClusterProvider != "" || !transientScope.MatchString(i.Unit) || len(i.Evidence) == 0 || i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives) > 0 || len(i.ClusterEvidence) > 0 || len(i.RunbookRuns) > 0 {
		return false
	}
	for _, e := range i.Evidence {
		if !pamEvidence(e) {
			return false
		}
	}
	return true
}

func pamEvidence(e Evidence) bool {
	return (e.Process == "sd-pam" || e.Process == "(sd-pam)") && strings.HasPrefix(e.Source, "ssh-journal:") && strings.TrimSpace(e.Message) == "pam_systemd(login:session): Failed to release session: Access denied"
}

// Commit the verified cohort once, preserving every incident and its original evidence.
func (s *Store) ClosePAMGroup(n NodeStatus, group []Incident, checked time.Time, active map[string]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	invalid := errors.New("세션 해제 검증 대상 또는 근거 변경")
	if checked.After(now) || now.Sub(checked) > time.Minute || active == nil || n.NodeID == "" || !s.matchesNodeIDLocked(n.Host, n.NodeID) {
		return invalid
	}
	valid := false
	for _, r := range s.state.RegisteredNodes {
		if r.Host == n.Host && r.Address == n.Address && n.Address != "" {
			valid = true
		}
	}
	if !valid {
		return invalid
	}
	expected := map[string]Incident{}
	for _, i := range group {
		expected[i.ID] = i
	}
	old := map[int]Incident{}
	for j, v := range s.state.Incidents {
		if v.Host != n.Host || v.NodeID != n.NodeID || v.Status == "resolved" || !IsPAMReleaseFailure(v) {
			continue
		}
		i, ok := expected[v.ID]
		if !ok || v.Status != i.Status || v.Unit != i.Unit || !v.LastSeen.Equal(i.LastSeen) || len(i.Evidence) != len(v.Evidence) || v.LastSeen.IsZero() || checked.Sub(v.LastSeen) < 3*time.Minute || active[v.Unit] || (v.Status != "open" && v.Status != "analyzed") {
			return invalid
		}
		for _, e := range v.Evidence {
			if e.SessionUnit != "" && (!transientScope.MatchString(e.SessionUnit) || active[e.SessionUnit]) {
				return invalid
			}
		}
		old[j] = v
	}
	if len(old) != len(group) || len(old) == 0 {
		return invalid
	}
	for j, v := range old {
		v.Status = "resolved"
		v.VerifiedAt = &now
		v.AgentReview = &SessionReview{Action: "close", At: now, CheckedAt: checked, LastSeen: v.LastSeen, Model: "systemd-user-bus", Cause: "pam-login-release", Reason: "사용자 버스 직접 조회 성공 · 대상 세션 종료 및 최근 3분간 PAM 해제 오류 미발생 확인"}
		s.state.Incidents[j] = v
	}
	if err := s.save(); err != nil {
		for j, v := range old {
			s.state.Incidents[j] = v
		}
		return err
	}
	return nil
}
