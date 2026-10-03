package core

import (
	"fmt"
	"os"
	"strings"
)

type KnowledgeReference struct {
	ID         string `json:"id"`
	IncidentID string `json:"incident_id"`
	Version    int    `json:"version"`
	Reason     string `json:"reason"`
	Caution    string `json:"caution"`
}

func TrainingKnowledge(v Incident) bool {
	if strings.HasPrefix(v.Unit, "kiki-e2e-") || strings.HasPrefix(v.Unit, "kiki-ready-") {
		return true
	}
	if v.Demo || strings.HasPrefix(v.Host, "demo-") {
		return true
	}
	for _, e := range v.Evidence {
		if e.Source == "demo-live" || e.Source == "demo" {
			return true
		}
	}
	return false
}
func VerifiedKnowledgeIndex(v Incident) int {
	if TrainingKnowledge(v) {
		return -1
	}
	for i := len(v.Feedback) - 1; i >= 0; i-- {
		if v.Feedback[i].Verified && strings.TrimSpace(v.Feedback[i].Resolution) != "" {
			return i
		}
	}
	return -1
}
func KnowledgeReferences(target Incident, related []Incident) []KnowledgeReference {
	out := []KnowledgeReference{}
	for _, v := range related {
		index := VerifiedKnowledgeIndex(v)
		if index < 0 {
			continue
		}
		reason := "같은 노드의 해결 기록"
		caution := "서비스와 증상·원인이 다를 수 있으므로 직접 적용하지 마세요."
		if target.Unit != "" && target.Unit == v.Unit {
			reason = "같은 서비스의 검증된 해결 기록"
			caution = "OS·버전·설정·현재 원인과 영향이 같은지 별도로 확인하세요."
		}
		out = append(out, KnowledgeReference{ID: fmt.Sprintf("%s:%d", v.ID, index+1), IncidentID: v.ID, Version: index + 1, Reason: reason, Caution: caution})
	}
	return out
}
func (s *Store) SetKnowledgeReferences(id string, refs []KnowledgeReference) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID == id {
			old := v.KnowledgeReferences
			v.KnowledgeReferences = append([]KnowledgeReference{}, refs...)
			if err := s.save(); err != nil {
				v.KnowledgeReferences = old
				return Incident{}, err
			}
			return *v, nil
		}
	}
	return Incident{}, os.ErrNotExist
}
