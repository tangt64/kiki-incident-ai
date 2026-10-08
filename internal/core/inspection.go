package core

import (
	"errors"
	"sort"
	"time"
)

// NodeInspection은 AI 감시기가 한 노드에서 확인한 근거와 판단을 보존한다.
type NodeInspection struct {
	SystemdKnown bool               `json:"systemd_known,omitempty"`
	ID           string             `json:"id"`
	Host         string             `json:"host"`
	At           time.Time          `json:"at"`
	Status       string             `json:"status"`
	Metrics      map[string]float64 `json:"metrics,omitempty"`
	Evidence     []Evidence         `json:"evidence,omitempty"`
	Summary      string             `json:"summary"`
	Analysis     string             `json:"analysis"`
	AIUsed       bool               `json:"ai_used"`
	AIAt         time.Time          `json:"ai_at,omitempty"`
	Model        string             `json:"model,omitempty"`
	Trigger      string             `json:"trigger"`
	Uncertainty  string             `json:"uncertainty,omitempty"`
}

func (s *Store) RecentNodeEvidence(host string, limit int) []Evidence {
	if limit < 1 {
		return []Evidence{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]Evidence, 0, limit)
	cutoff := time.Now().UTC().Add(-30 * time.Minute)
	for i := len(s.state.Events) - 1; i >= 0 && len(result) < limit; i-- {
		e := s.state.Events[i]
		if e.Host == host && !e.Time.Before(cutoff) {
			result = append(result, Evidence{EventID: e.ID, Time: e.Time, Message: e.Message, Source: e.Source})
		}
	}
	return result
}

func (s *Store) SaveInspection(v NodeInspection) (NodeInspection, error) {
	if v.Host == "" || v.At.IsZero() {
		return NodeInspection{}, errors.New("inspection host and time required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v.ID = newID("check-")
	if s.state.RemovedNodes[v.Host] {
		return NodeInspection{}, errors.New("node was removed")
	}
	s.state.Inspections = append(s.state.Inspections, v)
	if len(s.state.Inspections) > 1000 {
		s.state.Inspections = append([]NodeInspection(nil), s.state.Inspections[len(s.state.Inspections)-1000:]...)
	}
	if err := s.save(); err != nil {
		return NodeInspection{}, err
	}
	return v, nil
}

func (s *Store) Inspections(host string, limit int) []NodeInspection {
	if limit < 1 || limit > 100 {
		limit = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]NodeInspection, 0, limit)
	for i := len(s.state.Inspections) - 1; i >= 0 && len(result) < limit; i-- {
		v := s.state.Inspections[i]
		if host == "" || v.Host == host {
			result = append(result, v)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].At.After(result[j].At) })
	return result
}

// WatchSummaries returns one compact record per registered node, including uncollected nodes.
// Evidence and execution output are loaded only when the user opens a node's details.
func (s *Store) WatchSummaries() []NodeInspection {
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := map[string]NodeInspection{}
	for i := len(s.state.Inspections) - 1; i >= 0; i-- {
		v := s.state.Inspections[i]
		if _, ok := latest[v.Host]; ok {
			continue
		}
		v.Evidence = nil
		short := func(text string) string {
			r := []rune(text)
			if len(r) > 240 {
				return string(r[:240]) + "…"
			}
			return text
		}
		v.Analysis = short(v.Analysis)
		v.Summary = short(v.Summary)
		v.Uncertainty = short(v.Uncertainty)
		latest[v.Host] = v
	}
	rows := []NodeInspection{}
	for _, n := range s.state.RegisteredNodes {
		v, ok := latest[n.Host]
		if !ok {
			v = NodeInspection{Host: n.Host, Status: "unknown", Summary: "수집 대기"}
		}
		rows = append(rows, v)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Host < rows[j].Host })
	return rows
}

// RecordMonitoringAlert는 메트릭·systemd 이상을 같은 호스트의 열린 Incident로 묶는다.
func (s *Store) RecordMonitoringAlert(host, severity string, evidence []Evidence) (Incident, error) {
	if host == "" || len(evidence) == 0 || (severity != "warning" && severity != "critical") {
		return Incident{}, errors.New("monitoring alert requires host, severity and evidence")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := host + "|monitoring"
	now := time.Now().UTC()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.Key == key && v.Status != "resolved" {
			v.LastSeen = now
			v.Evidence = append(v.Evidence, evidence...)
			if len(v.Evidence) > 100 {
				v.Evidence = append([]Evidence(nil), v.Evidence[len(v.Evidence)-100:]...)
			}
			if err := s.save(); err != nil {
				return Incident{}, err
			}
			return *v, nil
		}
	}
	v := Incident{ID: newID("inc-"), Key: key, Title: "노드 모니터링 이상: " + host, Host: host, Status: "open", FirstSeen: now, LastSeen: now, Evidence: append([]Evidence(nil), evidence...)}
	s.state.Incidents = append(s.state.Incidents, v)
	if err := s.save(); err != nil {
		return Incident{}, err
	}
	return v, nil
}
