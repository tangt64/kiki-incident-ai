package core

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type ValidationScope struct {
	Pod    string            `json:"pod"`
	IDs    []string          `json:"ids"`
	Events map[string]string `json:"events"`
	Until  time.Time         `json:"-"`
}

func (v ValidationScope) Match(e Evidence) string {
	if !containerUID.MatchString(v.Pod) || e.EventID == "" || !strings.HasPrefix(e.Source, "ssh-journal:") || e.Time.IsZero() {
		return ""
	}
	if e.Process == "conmon" && containerUID.MatchString(e.Container) {
		for _, id := range v.IDs {
			if id == e.Container {
				return id
			}
		}
	}
	if e.Process == "pasta" && v.Events[strconv.FormatInt(e.Time.UnixMicro(), 10)] != "" {
		return "pasta"
	}
	return ""
}

func validationKey(host, pod, id string) string { return host + "|validation|" + pod + "|" + id }

// 지연 이벤트는 수집 중 Unit을 비우므로 원래 키와 모든 근거의 컨테이너를 함께 대조한다.
func (v ValidationScope) classifyLatency(i *Incident, now time.Time) {
	if !now.Before(v.Until) || !IsLatency(*i) || i.Environment != "" || i.NodeID == "" || len(i.Evidence) == 0 ||
		i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives) > 0 || len(i.ClusterEvidence) > 0 || i.Demo || i.SecurityRule != nil || i.Resource != nil || i.ClusterProvider != "" || len(i.RunbookRuns) > 0 {
		return
	}
	parts := strings.Split(i.Key, "|")
	if len(parts) != 4 || parts[0] != i.Host || !userManager.MatchString(parts[1]) || !containerUID.MatchString(parts[2]) {
		return
	}
	for _, e := range i.Evidence {
		if v.Match(e) != parts[2] {
			return
		}
	}
	i.Environment = "validation"
	i.Title = "검증 환경 · " + i.Title
}
func validationTitle(host, id string) string {
	return "검증 환경 · " + host + " · " + id[:min(12, len(id))]
}

// 원본은 보존하고 별도 이력에 저장된 근거만 운영 판정에서 제외한다.
func (s *Store) SplitValidation(parent Incident, v ValidationScope) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if parent.NodeID == "" || !userManager.MatchString(parent.Unit) || parent.Key != parent.Host+"|"+parent.Unit || parent.Demo {
		return parent, fmt.Errorf("환경 대상 불일치")
	}
	if s.validation == nil {
		s.validation = map[string]ValidationScope{}
	}
	v.Until = time.Now().Add(2 * time.Minute)
	s.validation[parent.Host+"|"+parent.NodeID] = v
	out := parent
	out.Evidence = nil
	out.LastSeen = time.Time{}
	changed := false
	for _, e := range parent.Evidence {
		id := v.Match(e)
		if id == "" {
			out.Evidence = append(out.Evidence, e)
			if e.Time.After(out.LastSeen) {
				out.LastSeen = e.Time
			}
			continue
		}
		key := validationKey(parent.Host, v.Pod, id)
		idx := -1
		found := false
		for j, t := range s.state.Incidents {
			if t.NodeID != parent.NodeID || t.Host != parent.Host {
				continue
			}
			task := IsContainerTask(t) && parent.TaskRefs[e.EventID] == t.ID
			if t.Key != key && !task {
				continue
			}
			for _, old := range t.Evidence {
				if old.EventID == e.EventID {
					found = true
					if task && t.Environment == "" {
						s.state.Incidents[j].Environment = "validation"
						s.state.Incidents[j].Title = "검증 환경 · " + t.Title
						changed = true
					}
					break
				}
			}
			if found {
				break
			}
			if t.Key == key && t.Status != "resolved" {
				idx = j
			}
		}
		if found {
			continue
		}
		if idx < 0 {
			idx = len(s.state.Incidents)
			s.state.Incidents = append(s.state.Incidents, Incident{ID: newID("inc-"), Host: parent.Host, NodeID: parent.NodeID, Environment: "validation", Key: key, Title: validationTitle(parent.Host, id), Status: "open", FirstSeen: e.Time})
		}
		t := &s.state.Incidents[idx]
		t.Evidence = append(append([]Evidence(nil), t.Evidence...), e)
		t.AgentReview = nil
		if e.Time.Before(t.FirstSeen) {
			t.FirstSeen = e.Time
		}
		if e.Time.After(t.LastSeen) {
			t.LastSeen = e.Time
		}
		changed = true
	}
	if changed {
		if err := s.save(); err != nil {
			return parent, err
		}
	}
	return out, nil
}

func (s *Store) SetValidation(host, address string, v *ValidationScope) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.state.RegisteredNodes {
		if n.Host != host || n.Address != address || n.ID == "" {
			continue
		}
		key := host + "|" + n.ID
		if v == nil {
			delete(s.validation, key)
			return
		}
		if s.validation == nil {
			s.validation = map[string]ValidationScope{}
		}
		v.Until = time.Now().Add(2 * time.Minute)
		s.validation[key] = *v
		return
	}
}
