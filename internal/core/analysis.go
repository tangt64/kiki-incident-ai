package core

import (
	"errors"
	"strings"
	"time"
)

// Analysis is advisory. These records never authorize or execute a recovery.
type ObservationRef struct {
	Host string `json:"host"`
	ID   string `json:"id"`
}

type AnalysisJob struct {
	IncidentSignal        string           `json:"incident_signal,omitempty"`
	ServiceProfileID      string           `json:"service_profile_id,omitempty"`
	ServiceProfileVersion string           `json:"service_profile_version,omitempty"`
	ServiceObservationID  string           `json:"service_observation_id,omitempty"`
	Plan                  *GoalPlan        `json:"plan,omitempty"`
	ID                    string           `json:"id"`
	Key                   string           `json:"key"`
	Kind                  string           `json:"kind"`
	Host                  string           `json:"host,omitempty"`
	IncidentID            string           `json:"incident_id,omitempty"`
	ObservationID         string           `json:"observation_id,omitempty"`
	Observations          []ObservationRef `json:"observations,omitempty"`
	SignalVersion         string           `json:"signal_version,omitempty"`
	InputVersion          string           `json:"input_version"`
	ConfigVersion         string           `json:"config_version,omitempty"`
	Model                 string           `json:"model,omitempty"`
	State                 string           `json:"state"`
	QueuedAt              time.Time        `json:"queued_at"`
	StartedAt             time.Time        `json:"started_at,omitempty"`
	FinishedAt            time.Time        `json:"finished_at,omitempty"`
	Error                 string           `json:"error,omitempty"`
	Text                  string           `json:"text,omitempty"`
	Messages              []AgentMessage   `json:"messages,omitempty"`
}

type AnalysisResult struct {
	Plan     *GoalPlan
	Text     string
	Messages []AgentMessage
}

func cloneAnalysis(v AnalysisJob) AnalysisJob {
	if v.Plan != nil {
		p := *v.Plan
		p.EvidenceIDs = append([]string(nil), p.EvidenceIDs...)
		v.Plan = &p
	}
	v.Observations = append([]ObservationRef(nil), v.Observations...)
	v.Messages = append([]AgentMessage(nil), v.Messages...)
	return v
}

func (s *Store) AnalysisJobs(limit int) []AnalysisJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 500 {
		limit = 50
	}
	result := []AnalysisJob{}
	for i := len(s.state.AnalysisJobs) - 1; i >= 0 && len(result) < limit; i-- {
		result = append(result, cloneAnalysis(s.state.AnalysisJobs[i]))
	}
	return result
}

func (s *Store) LatestAnalysis(key string) (AnalysisJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.state.AnalysisJobs) - 1; i >= 0; i-- {
		if s.state.AnalysisJobs[i].Key == key {
			return cloneAnalysis(s.state.AnalysisJobs[i]), true
		}
	}
	return AnalysisJob{}, false
}

func (s *Store) QueueAnalysis(v AnalysisJob) (AnalysisJob, error) {
	if v.Key == "" || v.InputVersion == "" || (v.Kind != "node" && v.Kind != "discussion" && v.Kind != "service-goal") {
		return AnalysisJob{}, errors.New("analysis kind, key and input version required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Host != "" && s.state.RemovedNodes[v.Host] {
		return AnalysisJob{}, errors.New("node was removed")
	}
	oldJobs := append([]AnalysisJob(nil), s.state.AnalysisJobs...)
	oldChecks := append([]NodeInspection(nil), s.state.Inspections...)
	for i := range s.state.AnalysisJobs {
		old := &s.state.AnalysisJobs[i]
		if old.Key == v.Key && old.State == "queued" {
			old.State, old.FinishedAt = "superseded", time.Now().UTC()
			s.analysisInspectionLocked(*old)
		}
	}
	v.ID, v.State, v.QueuedAt = newID("analysis-"), "queued", time.Now().UTC()
	v = cloneAnalysis(v)
	s.state.AnalysisJobs = append(s.state.AnalysisJobs, v)
	// Never discard a pending/running job. Completed history is bounded.
	for len(s.state.AnalysisJobs) > 500 {
		removed := false
		for i, job := range s.state.AnalysisJobs {
			if job.State != "queued" && job.State != "running" {
				s.state.AnalysisJobs = append(s.state.AnalysisJobs[:i:i], s.state.AnalysisJobs[i+1:]...)
				removed = true
				break
			}
		}
		if !removed {
			break
		}
	}
	s.analysisInspectionLocked(v)
	if err := s.save(); err != nil {
		s.state.AnalysisJobs, s.state.Inspections = oldJobs, oldChecks
		return AnalysisJob{}, err
	}
	return cloneAnalysis(v), nil
}

func (s *Store) StartAnalysis(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, job := range s.state.AnalysisJobs {
		if job.ID != id {
			continue
		}
		if job.State != "queued" {
			return errors.New("analysis is no longer queued")
		}
		oldChecks := append([]NodeInspection(nil), s.state.Inspections...)
		v := job
		v.State, v.StartedAt = "running", time.Now().UTC()
		s.state.AnalysisJobs[i] = v
		s.analysisInspectionLocked(v)
		if err := s.save(); err != nil {
			s.state.AnalysisJobs[i], s.state.Inspections = job, oldChecks
			return err
		}
		return nil
	}
	return errors.New("analysis not found")
}

func (s *Store) FinishAnalysis(id, state string, result AnalysisResult, detail string, current bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, job := range s.state.AnalysisJobs {
		if job.ID != id {
			continue
		}
		if job.State != "queued" && job.State != "running" {
			return nil
		}
		if state != "succeeded" && state != "failed" && state != "cancelled" {
			return errors.New("invalid analysis completion")
		}
		oldChecks := append([]NodeInspection(nil), s.state.Inspections...)
		oldMessages := append([]AgentMessage(nil), s.state.AgentMessages...)
		v := job
		v.State, v.FinishedAt, v.Error = state, time.Now().UTC(), boundedAnalysisText(detail)
		v.Text, v.Messages = boundedAnalysisText(result.Text), append([]AgentMessage(nil), result.Messages...)
		v.Plan = result.Plan
		v = cloneAnalysis(v)
		if len(v.Messages) > 32 {
			v.Messages = v.Messages[:32]
		}
		latest := true
		for j := i + 1; j < len(s.state.AnalysisJobs); j++ {
			if s.state.AnalysisJobs[j].Key == job.Key {
				latest = false
			}
		}
		if !current || !latest || !s.analysisObservationsCurrentLocked(job) {
			v.State = "stale"
			if (job.Kind == "node" || job.Kind == "discussion") && v.Error == "" {
				switch {
				case !current:
					v.Error = "분석 설정 또는 요청 변경"
				case !latest:
					v.Error = "같은 노드의 새 분석 요청으로 대체"
				default:
					v.Error = "노드 상태·근거 또는 점검 유효 시간 변경"
				}
			}
		}
		for j := range v.Messages {
			m := &v.Messages[j]
			m.ID, m.At, m.Source = newID("msg-"), v.FinishedAt, "llm"
			m.AnalysisJobID = v.ID
			m.Text = boundedAnalysisText(m.Text)
			if text := []rune(m.Text); len(text) > 1200 {
				m.Text = string(text[:1200])
			}
		}
		s.state.AnalysisJobs[i] = v
		s.analysisInspectionLocked(v)
		if v.State == "succeeded" {
			s.state.AgentMessages = append(s.state.AgentMessages, v.Messages...)
			s.state.AgentMessages = retainAgentMessages(s.state.AgentMessages)
		}
		if err := s.save(); err != nil {
			s.state.AnalysisJobs[i], s.state.Inspections, s.state.AgentMessages = job, oldChecks, oldMessages
			return err
		}
		return nil
	}
	return errors.New("analysis not found")
}

func boundedAnalysisText(v string) string {
	runes := []rune(strings.TrimSpace(v))
	if len(runes) > 6000 {
		runes = runes[:6000]
	}
	return string(runes)
}

// AnalysisInputsCurrent allows workers to stop before spending more inference
// on superseded observations. FinishAnalysis still rechecks under the write lock.
func (s *Store) AnalysisInputsCurrent(job AnalysisJob) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.analysisObservationsCurrentLocked(job)
}

// Allow 120s of GPU admission plus 150s inference only across matching scheduled samples.
const signalContinuityLimit = 5 * time.Minute

// MaxDiscussionContinuity bounds advisory work across consecutive samples.
// It is never used for node diagnosis or for authorizing recovery.
const MaxDiscussionContinuity = 7 * time.Minute

func (s *Store) analysisObservationsCurrentLocked(job AnalysisJob) bool {
	if job.Kind == "discussion" && job.IncidentID != "" && job.IncidentSignal != "" {
		found := false
		for _, v := range s.state.Incidents {
			if v.ID == job.IncidentID {
				found = v.DiscussionSignal() == job.IncidentSignal
				break
			}
		}
		if !found {
			return false
		}
	}
	if job.Kind == "service-goal" {
		v := s.recoveryViewLocked(job.ServiceProfileID, time.Now().UTC())
		return v.Profile.ID != "" && v.Profile.Version == job.ServiceProfileVersion && v.Observation.ID == job.ServiceObservationID
	}
	if job.Kind == "node" && job.SignalVersion != "" && job.ObservationID != "" && len(job.Observations) == 0 {
		if s.state.RemovedNodes[job.Host] {
			return false
		}
		for j := len(s.state.Inspections) - 1; j >= 0; j-- {
			v := s.state.Inspections[j]
			if v.Host != job.Host {
				continue
			}
			if !s.matchesNodeIDLocked(v.Host, v.NodeID) || v.AnalysisSignal() != job.SignalVersion {
				return false
			}
			if v.AnalysisTarget != "" {
				ok := false
				for _, n := range s.state.RegisteredNodes {
					if n.Host == v.Host && digestJSON(n.Address) == v.AnalysisTarget {
						ok = true
						break
					}
				}
				if !ok {
					return false
				}
			}
			if v.ID == job.ObservationID {
				return j == latestNodeIndex(s.state.Inspections, v.Host) || (v.Trigger == "scheduled" && v.NodeID != "" && v.AnalysisTarget != "" && time.Since(v.At) <= signalContinuityLimit && !v.At.After(time.Now().Add(time.Minute)))
			}
			if v.Trigger != "scheduled" || v.NodeID == "" || v.AnalysisTarget == "" || job.ConfigVersion == "" || time.Since(v.At) > signalContinuityLimit || v.At.After(time.Now().Add(time.Minute)) {
				return false
			}
		}
		return false
	}
	refs := job.Observations
	if job.ObservationID != "" {
		refs = append(append([]ObservationRef(nil), refs...), ObservationRef{job.Host, job.ObservationID})
	}
	if job.Host != "" && s.state.RemovedNodes[job.Host] {
		return false
	}
	for _, ref := range refs {
		if s.state.RemovedNodes[ref.Host] {
			return false
		}
		if job.Kind == "discussion" && job.ConfigVersion != "" && job.SignalVersion != "" {
			if !s.discussionObservationCurrentLocked(ref) {
				return false
			}
			continue
		}
		found := false
		for i := len(s.state.Inspections) - 1; i >= 0; i-- {
			if s.state.Inspections[i].Host == ref.Host {
				found = s.state.Inspections[i].ID == ref.ID
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// 정기 점검이 토론을 앞질러도 원래 표본부터 모든 중간 표본이 같은
// 등록 노드, 주소, 증상을 가리킬 때만 발언을 게시한다. 실행 승인은 별도다.
func (s *Store) discussionObservationCurrentLocked(ref ObservationRef) bool {
	now := time.Now()
	newer := now
	continuous := true
	var signal string
	for n := len(s.state.Inspections) - 1; n >= 0; n-- {
		v := s.state.Inspections[n]
		if v.Host != ref.Host {
			continue
		}
		// The shared model may queue behind node inference. Beyond five
		// minutes, require a fresh sample and a gap-free scheduled chain.
		gap := newer.Sub(v.At)
		continuous = continuous && gap >= 0 && gap <= 90*time.Second && v.Trigger == "scheduled" && v.AnalysisTarget != "" && v.NodeID != ""
		newer = v.At
		age := now.Sub(v.At)
		if !s.matchesNodeIDLocked(ref.Host, v.NodeID) || age > MaxDiscussionContinuity || (age > signalContinuityLimit && !continuous) || v.At.After(now.Add(time.Minute)) {
			return false
		}
		if signal == "" && v.AnalysisTarget != "" {
			matched := false
			for _, node := range s.state.RegisteredNodes {
				if node.Host == v.Host && node.ID == v.NodeID && digestJSON(node.Address) == v.AnalysisTarget {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		if signal == "" && v.ID == ref.ID {
			return true
		}
		if v.NodeID == "" || v.AnalysisTarget == "" || v.Trigger != "scheduled" && !(v.ID == ref.ID && v.Trigger == "manual") {
			return false
		}
		current := v.AnalysisSignal()
		if signal != "" && signal != current {
			return false
		}
		if v.ID == ref.ID {
			return true
		}
		signal = current
	}
	return false
}

func latestNodeIndex(checks []NodeInspection, host string) int {
	for j := len(checks) - 1; j >= 0; j-- {
		if checks[j].Host == host {
			return j
		}
	}
	return -1
}

func (s *Store) analysisInspectionLocked(job AnalysisJob) {
	if job.Kind != "node" {
		return
	}
	for i := range s.state.Inspections {
		v := &s.state.Inspections[i]
		if v.ID != job.ObservationID {
			continue
		}
		v.AnalysisState, v.AnalysisJobID, v.AnalysisError = job.State, job.ID, job.Error
		if job.State == "succeeded" {
			v.Analysis, v.AIUsed, v.Model, v.AIAt = job.Text, true, job.Model, job.FinishedAt
			v.AnalysisObservationID = job.ObservationID
			v.AnalysisConfigVersion = job.ConfigVersion
			if idx := latestNodeIndex(s.state.Inspections, job.Host); idx > i && job.SignalVersion != "" && len(job.Observations) == 0 {
				latest := &s.state.Inspections[idx]
				latest.Analysis, latest.AIUsed, latest.Model, latest.AIAt = job.Text, true, job.Model, job.FinishedAt
				latest.AnalysisObservationID, latest.AnalysisJobID, latest.AnalysisConfigVersion = job.ObservationID, job.ID, job.ConfigVersion
				latest.AnalysisState, latest.AnalysisError = "reused", ""
			}
		}
		return
	}
}

// Startup reconciliation never replays a recovery or an obsolete model request.
// The next observation schedules analysis using current evidence and settings.
func (s *Store) RecoverAnalysisJobs() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldJobs := append([]AnalysisJob(nil), s.state.AnalysisJobs...)
	oldChecks := append([]NodeInspection(nil), s.state.Inspections...)
	changed := false
	for i := range s.state.AnalysisJobs {
		job := &s.state.AnalysisJobs[i]
		if job.State == "queued" || job.State == "running" {
			job.State, job.FinishedAt, job.Error = "interrupted", time.Now().UTC(), "server restarted; awaiting fresh evidence"
			s.analysisInspectionLocked(*job)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := s.save(); err != nil {
		s.state.AnalysisJobs, s.state.Inspections = oldJobs, oldChecks
		return err
	}
	return nil
}
