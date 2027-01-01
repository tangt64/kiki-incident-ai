package core

import (
	"errors"
	"maps"
	"regexp"
	"sort"
	"strings"
	"time"
)

// NodeInspection은 AI 감시기가 한 노드에서 확인한 근거와 판단을 보존한다.
type NodeInspection struct {
	AnalysisTarget        string             `json:"analysis_target,omitempty"`
	NodeID                string             `json:"node_id,omitempty"`
	ServiceState          string             `json:"service_state,omitempty"`
	AnalysisState         string             `json:"analysis_state,omitempty"`
	AnalysisConfigVersion string             `json:"analysis_config_version,omitempty"`
	AnalysisJobID         string             `json:"analysis_job_id,omitempty"`
	AnalysisObservationID string             `json:"analysis_observation_id,omitempty"`
	AnalysisError         string             `json:"analysis_error,omitempty"`
	SystemdKnown          bool               `json:"systemd_known,omitempty"`
	ID                    string             `json:"id"`
	Host                  string             `json:"host"`
	At                    time.Time          `json:"at"`
	Status                string             `json:"status"`
	Metrics               map[string]float64 `json:"metrics,omitempty"`
	EvidenceCount         int                `json:"evidence_count,omitempty"`
	Evidence              []Evidence         `json:"evidence,omitempty"`
	Summary               string             `json:"summary"`
	Analysis              string             `json:"analysis"`
	AIUsed                bool               `json:"ai_used"`
	AIAt                  time.Time          `json:"ai_at,omitempty"`
	Model                 string             `json:"model,omitempty"`
	Trigger               string             `json:"trigger"`
	Uncertainty           string             `json:"uncertainty,omitempty"`
}

var materialJournal = regexp.MustCompile(`(?i)\b(fail(ed|ure)?|error|denied|fatal|panic|critical|timeout|unavailable|refused|oom|invalid|segfault|corrupt|killed|warn(ing)?|degraded|exception|slow-api|avc: *denied|[45][0-9]{2} (error|bad|service)|HTTP/[^ ]+" [45][0-9]{2})\b`)

func (v *NodeInspection) BindAnalysisTarget(address string) {
	if address != "" {
		v.AnalysisTarget = digestJSON(address)
	}
}

const SSHFailureObservation = "SSH 확인: 서비스 failed 상태 · 자율 복구 사전 관측"

// AnalysisSignal separates changes in operational conditions from measurement
// jitter. It is only a scheduling hint, never an authorization or evidence ID.
func (v NodeInspection) AnalysisSignal() string {
	signals := []string{v.Host, v.NodeID, v.AnalysisTarget, v.Status, v.ServiceState}
	if v.SystemdKnown {
		signals = append(signals, "systemd-known")
	}
	if _, ok := v.Metrics["up"]; ok {
		signals = append(signals, "up-known")
	}
	if up, ok := v.Metrics["up"]; ok && up == 0 {
		signals = append(signals, "down")
	}
	for _, key := range []string{"cpu_percent", "memory_percent", "disk_percent"} {
		if _, ok := v.Metrics[key]; ok {
			signals = append(signals, key+"-known")
		}
		if v.Metrics[key] >= 90 {
			signals = append(signals, key)
		}
	}
	units := map[string]bool{}
	for _, e := range v.Evidence {
		// 자체 재확인 기록은 별도 증상이 아니다. 실제 systemd 관측은 비교한다.
		if e.Source == "autopilot-ssh" && e.Message == SSHFailureObservation {
			continue
		}
		units["source:"+e.Source] = true
		if e.Source == "prometheus" || e.Source == "procfs" || e.Source == "cpu-inspection" {
			continue
		}
		if (strings.Contains(e.Source, "journal") || e.Source == "loki" || strings.HasPrefix(e.Source, "loki:")) && (e.Severity == "" || e.Severity == "info") && !materialJournal.MatchString(e.Message) {
			continue
		}
		units[digestJSON([]string{e.Source, e.Severity, e.Message, e.Process, e.Container})] = true
	}
	names := make([]string, 0, len(units))
	for unit := range units {
		names = append(names, unit)
	}
	sort.Strings(names)
	return digestJSON(append(signals, names...))
}

// 같은 실패를 확인한 systemd 표본은 토론에서만 중복을 접는다.
// 외부 journal 이벤트와 실행·승인 변경은 동일 문구라도 새 근거다.
func (v Incident) DiscussionSignal() string {
	signals := []string{v.ID, v.NodeID, v.Host, v.Unit, v.Status, v.Environment, v.ApprovedBy, v.AutopilotPolicyVersion, v.AutoApprovedFingerprint, digestJSON(v.RunbookRuns)}
	// A periodic SSH inspection can observe the same transient failure during
	// a lab discussion. Keep the observation in history, but do not invalidate
	// that discussion for this exact redundant systemd line.
	lab := false
	if !v.Demo && v.Unit == "kiki-demo-fault-agent.service" {
		for _, e := range v.Evidence {
			if e.Source == "demo-live" && strings.HasPrefix(e.Message, v.Unit+": failed ") {
				lab = true
				break
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range v.Evidence {
		if lab && e.Source == "systemd" && e.EventID == "" && e.Severity == "critical" && e.Message == "실패한 서비스: "+v.Unit+" loaded failed failed /usr/bin/false" && !e.MemoryPressure && !e.RootDiskPressure && e.Container == "" && e.Process == "" && e.SessionUnit == "" {
			continue
		}
		if e.Source == "systemd" && e.EventID == "" || e.Source == "autopilot-ssh" && e.Message == SSHFailureObservation {
			e.Time, e.EventID = time.Time{}, ""
			e.FirstObserved, e.RepeatCount = "", 0
			key := digestJSON(e)
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		signals = append(signals, digestJSON(e))
	}
	return digestJSON(signals)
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
	if v.NodeID != "" && v.NodeID != s.nodeIDLocked(v.Host) {
		return NodeInspection{}, errors.New("node registration changed during inspection")
	}
	v.ID = newID("check-")
	v.NodeID = s.nodeIDLocked(v.Host)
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
	v := s.monitor.ops.Load()
	if v == nil {
		return []NodeInspection{}
	}
	out := make([]NodeInspection, len(v.nodes))
	copy(out, v.nodes)
	for i := range out {
		out[i].Metrics = maps.Clone(out[i].Metrics)
	}
	return out
}
func (s *Store) watchLocked() []NodeInspection {
	latest := map[string]NodeInspection{}
	ids := make(map[string]string, len(s.state.RegisteredNodes))
	for _, n := range s.state.RegisteredNodes {
		ids[n.Host] = n.ID
	}
	for i := len(s.state.Inspections) - 1; i >= 0; i-- {
		if len(latest) == len(ids) {
			break
		}
		row := &s.state.Inspections[i]
		id, ok := ids[row.Host]
		if !ok || (id != row.NodeID && (row.NodeID != "" || !s.state.RemovedNodeTimes[row.Host].IsZero())) {
			continue
		}
		if _, ok := latest[row.Host]; ok {
			continue
		}
		v := *row
		v.Metrics = maps.Clone(v.Metrics)
		v.EvidenceCount = len(v.Evidence)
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
	if s.state.RemovedNodes[host] {
		return Incident{}, errors.New("node was removed")
	}
	key := host + "|monitoring"
	now := time.Now().UTC()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.Key == key && v.NodeID == s.nodeIDLocked(host) && v.Status != "resolved" {
			v.LastSeen = now
			for _, e := range evidence {
				recordObservation(v, e)
			}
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
	v := Incident{NodeID: s.nodeIDLocked(host), ID: newID("inc-"), Key: key, Title: "노드 모니터링 이상: " + host, Host: host, Status: "open", FirstSeen: now, LastSeen: now, Evidence: append([]Evidence(nil), evidence...)}
	s.state.Incidents = append(s.state.Incidents, v)
	if err := s.save(); err != nil {
		return Incident{}, err
	}
	return v, nil
}
