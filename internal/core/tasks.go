package core

import (
	"errors"
	"reflect"
	"time"
)

// GeneratedTask is the reviewed artifact; connection secrets are never stored here.
type GeneratedTask struct {
	Activity     string            `json:"activity,omitempty"`
	ActivityAt   time.Time         `json:"activity_at,omitempty"`
	ID           string            `json:"id"`
	IncidentID   string            `json:"incident_id"`
	CreatedAt    time.Time         `json:"created_at"`
	Engine       string            `json:"engine"`
	Host         string            `json:"host"`
	Unit         string            `json:"unit"`
	Code         string            `json:"code"`
	Fingerprint  string            `json:"fingerprint"`
	Executable   bool              `json:"executable"`
	Reason       string            `json:"reason,omitempty"`
	Messages     []AgentMessage    `json:"messages,omitempty"`
	Events       []TaskEvent       `json:"events,omitempty"`
	Verification *TaskVerification `json:"verification,omitempty"`
	ParentTaskID string            `json:"parent_task_id,omitempty"`
	Runs         []RunbookRun      `json:"runs,omitempty"`
}

type IncidentTaskRef struct {
	ID        string    `json:"id"`
	Engine    string    `json:"engine"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Store) IncidentTaskHistory(id string) []IncidentTaskRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	refs := []IncidentTaskRef{}
	for j := len(s.state.GeneratedTasks) - 1; j >= 0; j-- {
		t := s.state.GeneratedTasks[j]
		if t.IncidentID == id {
			refs = append(refs, IncidentTaskRef{t.ID, t.Engine, t.CreatedAt})
		}
	}
	return refs
}

func (s *Store) GeneratedTask(id string) (GeneratedTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.state.GeneratedTasks {
		if t.ID == id {
			t.Messages = append([]AgentMessage(nil), t.Messages...)
			t.Events = append([]TaskEvent(nil), t.Events...)
			t.Runs = append([]RunbookRun(nil), t.Runs...)
			return t, true
		}
	}
	return GeneratedTask{}, false
}
func (s *Store) GeneratedTaskSummaries() []GeneratedTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]GeneratedTask, 0, len(s.state.GeneratedTasks))
	for _, t := range s.state.GeneratedTasks {
		t.Code = ""
		t.Messages = nil
		t.Events = nil
		t.Runs = append([]RunbookRun(nil), t.Runs...)
		for i := range t.Runs {
			t.Runs[i].Output = ""
		}
		if t.Verification != nil {
			v := *t.Verification
			v.Details = ""
			t.Verification = &v
		}
		out = append(out, t)
	}
	return out
}
func (s *Store) SetTaskActivity(id, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.GeneratedTasks {
		t := &s.state.GeneratedTasks[i]
		if t.ID == id {
			old := *t
			t.Activity = state
			t.ActivityAt = time.Now().UTC()
			if err := s.save(); err != nil {
				*t = old
				return err
			}
			return nil
		}
	}
	return errors.New("task not found")
}
func (s *Store) RecoverTaskActivity() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.state.GeneratedTasks {
		t := &s.state.GeneratedTasks[i]
		if t.Activity == "checking" || t.Activity == "executing" || t.Activity == "verifying" {
			t.Activity = "interrupted"
			t.Events = append(t.Events, TaskEvent{At: time.Now().UTC(), Phase: "interrupted", Message: "서버 재시작으로 작업 연결이 끊겼습니다. 실제 노드 상태를 확인하세요. 자동 재실행하지 않습니다."})
			changed = true
		}
	}
	if changed {
		return s.save()
	}
	return nil
}

func (s *Store) SaveGeneratedTask(task GeneratedTask) (GeneratedTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if task.IncidentID == "" || task.Code == "" || task.Fingerprint == "" {
		return GeneratedTask{}, errors.New("generated artifact required")
	}
	found := false
	for _, incident := range s.state.Incidents {
		if incident.ID == task.IncidentID && incident.Host == task.Host && incident.Unit == task.Unit {
			found = true
			for _, run := range incident.RunbookRuns {
				if run.Runbook == "generated-"+task.Engine+"-"+task.Unit && run.Fingerprint == task.Fingerprint {
					task.Runs = append(task.Runs, run)
				}
			}
		}
	}
	if !found {
		return GeneratedTask{}, errors.New("matching incident required")
	}
	for _, old := range s.state.GeneratedTasks {
		if old.IncidentID == task.IncidentID && old.Engine == task.Engine && old.Fingerprint == task.Fingerprint {
			return old, nil
		}
	}
	if len(s.state.GeneratedTasks) >= 2000 {
		return GeneratedTask{}, errors.New("generated task limit reached")
	}
	for _, m := range s.state.AgentMessages {
		if m.IncidentID == task.IncidentID {
			task.Messages = append(task.Messages, m)
		}
	}
	task.ID, task.CreatedAt = newID("task-"), time.Now().UTC()
	s.state.GeneratedTasks = append(s.state.GeneratedTasks, task)
	if err := s.save(); err != nil {
		s.state.GeneratedTasks = s.state.GeneratedTasks[:len(s.state.GeneratedTasks)-1]
		return GeneratedTask{}, err
	}
	return task, nil
}

func (s *Store) GeneratedTasks() []GeneratedTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := append([]GeneratedTask{}, s.state.GeneratedTasks...)
	for i := range result {
		result[i].Messages = append([]AgentMessage{}, result[i].Messages...)
		result[i].Runs = append([]RunbookRun{}, result[i].Runs...)
		result[i].Events = append([]TaskEvent{}, result[i].Events...)
		if result[i].Verification != nil {
			v := *result[i].Verification
			result[i].Verification = &v
		}
	}
	return result
}

type TaskEvent struct {
	At      time.Time `json:"at"`
	Phase   string    `json:"phase"`
	Message string    `json:"message"`
}
type TaskVerification struct {
	At        time.Time `json:"at"`
	State     string    `json:"state"`
	Recovered bool      `json:"recovered"`
	Details   string    `json:"details"`
}

func (s *Store) UpdateTask(id string, event TaskEvent, verification *TaskVerification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.GeneratedTasks {
		t := &s.state.GeneratedTasks[i]
		if t.ID != id {
			continue
		}
		old := *t
		event.At = time.Now().UTC()
		t.Events = append(append([]TaskEvent{}, t.Events...), event)
		if len(t.Events) > 100 {
			t.Events = t.Events[len(t.Events)-100:]
		}
		if verification != nil {
			t.Verification = verification
		}
		if err := s.save(); err != nil {
			*t = old
			return err
		}
		return nil
	}
	return errors.New("task not found")
}

// FollowUp preserves failed history and creates an unapproved investigation from fresh remote evidence.
func (s *Store) FollowUp(parentID, parentTaskID string, evidence []Evidence) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(evidence) == 0 {
		return Incident{}, errors.New("fresh evidence required")
	}
	var parent *Incident
	for i := range s.state.Incidents {
		if s.state.Incidents[i].ID == parentID {
			parent = &s.state.Incidents[i]
			break
		}
	}
	if parent == nil {
		return Incident{}, errors.New("incident not found")
	}
	if parent.Demo || s.nodeIDLocked(parent.Host) == "" || !s.matchesNodeIDLocked(parent.Host, parent.NodeID) {
		return Incident{}, errors.New("incident does not match the registered node")
	}
	for _, t := range s.state.GeneratedTasks {
		if t.ParentTaskID == parentTaskID {
			for _, v := range s.state.Incidents {
				if v.ID == t.IncidentID {
					return v, nil
				}
			}
		}
	}
	now := time.Now().UTC()
	v := Incident{ID: newID("inc-"), NodeID: s.nodeIDLocked(parent.Host), Environment: parent.Environment, Key: parent.Key + "/follow-up/" + newID(""), Title: parent.Title + " · 재진단", Host: parent.Host, Unit: parent.Unit, Status: "open", FirstSeen: now, LastSeen: now, Evidence: evidence, Related: []string{parentID}}
	s.state.Incidents = append(s.state.Incidents, v)
	if err := s.save(); err != nil {
		s.state.Incidents = s.state.Incidents[:len(s.state.Incidents)-1]
		return Incident{}, err
	}
	return v, nil
}
func (s *Store) LinkTaskParent(id, parent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.GeneratedTasks {
		if s.state.GeneratedTasks[i].ID == id {
			old := s.state.GeneratedTasks[i].ParentTaskID
			s.state.GeneratedTasks[i].ParentTaskID = parent
			if err := s.save(); err != nil {
				s.state.GeneratedTasks[i].ParentTaskID = old
				return err
			}
			return nil
		}
	}
	return errors.New("task not found")
}
func (s *Store) VerifyService(id, state, details string) error {
	i, ok := s.Get(id)
	if !ok {
		return errors.New("incident not found")
	}
	return s.VerifyServiceSnapshot(i, state, details)
}
func (s *Store) VerifyServiceSnapshot(snapshot Incident, state, details string) error {
	id := snapshot.ID
	if state != "active" && state != "oneshot-success" {
		return errors.New("service is not active")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if !snapshot.LastSeen.Equal(v.LastSeen) || snapshot.NodeID != v.NodeID || snapshot.Unit != v.Unit || snapshot.Host != v.Host || len(snapshot.Evidence) != len(v.Evidence) || snapshot.ArchivedEvidenceCount != v.ArchivedEvidenceCount {
			return errors.New("incident changed during verification")
		}
		if v.Status != "approved" || v.ApprovedBy == "" {
			return errors.New("approved incident required")
		}
		if !reflect.DeepEqual(snapshot.RunbookRuns, v.RunbookRuns) {
			return errors.New("execution history changed during verification")
		}
		if !latestExecutionSucceeded(*v) {
			return errors.New("successful execution after the latest evidence required")
		}
		old := *v
		now := time.Now().UTC()
		v.Status = "resolved"
		v.VerifiedAt = &now
		v.Feedback = append(append([]Feedback{}, v.Feedback...), Feedback{At: now, Engineer: v.ApprovedBy, Resolution: details, Verified: true})
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("incident not found")
}

func latestExecutionSucceeded(v Incident) bool {
	for i := len(v.RunbookRuns) - 1; i >= 0; i-- {
		r := v.RunbookRuns[i]
		if r.Mode == "execute" {
			return r.ExitCode == 0 && !r.At.IsZero() && !r.At.Before(v.LastSeen)
		}
	}
	return false
}

// ResolveTaskParents closes the same failure chain after the replacement is remotely verified.
func (s *Store) ResolveTaskParents(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := append([]Incident{}, s.state.Incidents...)
	current := id
	var verifiedAt time.Time
	changed := false
	for depth := 0; depth < 100; depth++ {
		var child, parent *GeneratedTask
		for i := range s.state.GeneratedTasks {
			if s.state.GeneratedTasks[i].ID == current {
				child = &s.state.GeneratedTasks[i]
				break
			}
		}
		if child == nil || child.ParentTaskID == "" {
			break
		}
		for i := range s.state.GeneratedTasks {
			if s.state.GeneratedTasks[i].ID == child.ParentTaskID {
				parent = &s.state.GeneratedTasks[i]
				break
			}
		}
		if parent == nil || parent.Host != child.Host || parent.Unit != child.Unit {
			break
		}
		var childIncident, parentIncident *Incident
		for i := range s.state.Incidents {
			v := &s.state.Incidents[i]
			if v.ID == child.IncidentID {
				childIncident = v
			}
			if v.ID == parent.IncidentID {
				parentIncident = v
			}
		}
		if childIncident == nil || parentIncident == nil || childIncident.Status != "resolved" || childIncident.VerifiedAt == nil {
			break
		}
		if verifiedAt.IsZero() {
			verifiedAt = *childIncident.VerifiedAt
		}
		if childIncident.Demo || parentIncident.Demo || childIncident.Host != parentIncident.Host || childIncident.Unit != parentIncident.Unit ||
			s.nodeIDLocked(childIncident.Host) == "" || !s.matchesNodeIDLocked(childIncident.Host, childIncident.NodeID) || !s.matchesNodeIDLocked(parentIncident.Host, parentIncident.NodeID) || parentIncident.LastSeen.IsZero() ||
			parentIncident.LastSeen.After(verifiedAt) {
			break
		}
		if parentIncident.Status != "resolved" {
			now := time.Now().UTC()
			parentIncident.Status = "resolved"
			parentIncident.VerifiedAt = &now
			parentIncident.Feedback = append(append([]Feedback{}, parentIncident.Feedback...), Feedback{At: now, Engineer: childIncident.ApprovedBy, Resolution: "후속 작업 " + child.ID + "에서 동일 서비스 복구 검증 완료", Verified: true})
			changed = true
		}
		current = parent.ID
	}
	if changed {
		if err := s.save(); err != nil {
			s.state.Incidents = previous
			return err
		}
	}
	return nil
}
