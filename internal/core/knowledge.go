package core

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

var ErrKnowledgeConflict = errors.New("지식 버전이 변경되었습니다. 새로고침 후 다시 확인하세요")

type KnowledgeControl struct {
	Excluded  bool      `json:"excluded"`
	Reason    string    `json:"reason"`
	Revision  int       `json:"revision"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Preserve verification history for retention while independently controlling retrieval.
func RAGKnowledgeIndex(v Incident) int {
	if v.KnowledgeControl != nil && v.KnowledgeControl.Excluded {
		return -1
	}
	return VerifiedKnowledgeIndex(v)
}

func (s *Store) UpdateKnowledge(id string, expectedVersion, expectedRevision int, actor string, control *KnowledgeControl, resolution string, verified bool) error {
	if strings.TrimSpace(actor) == "" {
		return errors.New("지식 변경 주체가 필요합니다")
	}
	if control != nil {
		control.Reason = strings.TrimSpace(control.Reason)
		if len([]rune(control.Reason)) > 300 || control.Reason == "" {
			return errors.New("변경 사유를 1..300자로 입력하세요")
		}
	} else if strings.TrimSpace(resolution) == "" || len([]rune(resolution)) > 12000 {
		return errors.New("해결 내용을 1..12000자로 입력하세요")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		revision := 0
		if v.KnowledgeControl != nil {
			revision = v.KnowledgeControl.Revision
		}
		if len(v.Feedback) == 0 {
			return os.ErrNotExist
		}
		if expectedVersion != len(v.Feedback) || expectedRevision != revision {
			return ErrKnowledgeConflict
		}
		oldControl, oldFeedback := v.KnowledgeControl, v.Feedback
		if control != nil {
			copy := *control
			copy.Revision = revision + 1
			copy.UpdatedBy = actor
			copy.UpdatedAt = time.Now().UTC()
			v.KnowledgeControl = &copy
		} else {
			if verified && (v.Status != "resolved" || TrainingKnowledge(*v)) {
				return errors.New("해결 완료된 실제 사례만 검증된 지식으로 저장할 수 있습니다")
			}
			if len(v.Feedback) >= 1000 {
				return errors.New("지식 버전 1000개 한도입니다")
			}
			v.Feedback = append(append([]Feedback{}, v.Feedback...), Feedback{At: time.Now().UTC(), Engineer: actor, Resolution: strings.TrimSpace(resolution), Verified: verified})
		}
		if err := s.save(); err != nil {
			v.KnowledgeControl = oldControl
			v.Feedback = oldFeedback
			return err
		}
		return nil
	}
	return os.ErrNotExist
}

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
	if v.SecurityRule != nil && (!v.SecurityRule.HadFailure || v.SecurityRule.LastResult != "pass" || v.SecurityRule.KnowledgeScanID != v.SecurityRule.LastScanID) {
		return -1
	}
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
		index := RAGKnowledgeIndex(v)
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
