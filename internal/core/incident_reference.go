package core

import (
	"sort"
	"strings"
	"time"
)

type IncidentSearchItem struct {
	ID       string    `json:"id"`
	Host     string    `json:"host"`
	Unit     string    `json:"unit,omitempty"`
	Title    string    `json:"title"`
	Status   string    `json:"status"`
	Severity string    `json:"severity"`
	LastSeen time.Time `json:"last_seen"`
}

func referenceShort(text string, limit int) string {
	r := []rune(text)
	if len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return text
}

// Search metadata only: no journals, generated code or execution output in the response.
func (s *Store) SearchIncidents(query, host string, limit int) []IncidentSearchItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 12 {
		limit = 12
	}
	items := make([]IncidentSearchItem, 0)
	terms := strings.Fields(strings.ToLower(query))
	for _, v := range s.state.Incidents {
		if host != "" && v.Host != host {
			continue
		}
		hay := strings.ToLower(v.ID + " " + v.Host + " " + v.Unit + " " + v.Title)
		match := true
		for _, term := range terms {
			if !strings.Contains(hay, term) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		severity := "unknown"
		levels := append([]string(nil), v.ArchivedEvidenceLevels...)
		for _, e := range v.Evidence {
			levels = append(levels, e.Severity)
		}
		for _, l := range levels {
			if l == "critical" || l == "error" {
				severity = "critical"
				break
			}
			if l == "warning" {
				severity = "warning"
			}
		}
		items = append(items, IncidentSearchItem{ID: v.ID, Host: v.Host, Unit: referenceShort(v.Unit, 180), Title: referenceShort(v.Title, 160), Status: v.Status, Severity: severity, LastSeen: v.LastSeen})
	}
	sort.Slice(items, func(i, j int) bool {
		if (items[i].Status == "resolved") != (items[j].Status == "resolved") {
			return items[i].Status != "resolved"
		}
		if !items[i].LastSeen.Equal(items[j].LastSeen) {
			return items[i].LastSeen.After(items[j].LastSeen)
		}
		return items[i].ID < items[j].ID
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

// Copy bounded context while holding the lock; never load archived journals for a question.
func (s *Store) IncidentQuestionSnapshot(id string) (Incident, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.state.Incidents {
		if v.ID != id {
			continue
		}
		out := Incident{ID: v.ID, Host: v.Host, Unit: referenceShort(v.Unit, 180), Title: referenceShort(v.Title, 160), Status: v.Status, LastSeen: v.LastSeen, Diagnosis: referenceShort(v.Diagnosis, 1200), DiagnosisSource: v.DiagnosisSource, ActionProposal: referenceShort(v.ActionProposal, 900), ApprovedBy: v.ApprovedBy, Demo: v.Demo, ArchivedEvidenceCount: v.ArchivedEvidenceCount}
		if v.VerifiedAt != nil {
			at := *v.VerifiedAt
			out.VerifiedAt = &at
		}
		if d := s.effectiveResponseDecision(v); d != nil {
			copy := *d
			copy.Reason = referenceShort(copy.Reason, 500)
			out.ResponseDecision = &copy
		}
		start := len(v.Evidence) - 5
		if start < 0 {
			start = 0
		}
		for _, e := range v.Evidence[start:] {
			e.Message = referenceShort(e.Message, 600)
			out.Evidence = append(out.Evidence, e)
		}
		start = len(v.RunbookRuns) - 3
		if start < 0 {
			start = 0
		}
		for _, r := range v.RunbookRuns[start:] {
			r.Output = referenceShort(r.Output, 800)
			r.AutomaticRepair = nil
			out.RunbookRuns = append(out.RunbookRuns, r)
		}
		start = len(v.Feedback) - 2
		if start < 0 {
			start = 0
		}
		for _, f := range v.Feedback[start:] {
			f.Resolution = referenceShort(f.Resolution, 500)
			out.Feedback = append(out.Feedback, f)
		}
		return out, true
	}
	return Incident{}, false
}
