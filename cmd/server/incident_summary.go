package main

import (
	"kiki-incident-ai/internal/core"
	"net/http"
	"unicode/utf8"
)

// Lists never carry complete journals or command output. Details remain available
// through the authenticated incident endpoint when the user opens them.
type incidentSummary struct {
	core.Incident
	EvidenceCount  int      `json:"evidence_count"`
	EvidenceLevels []string `json:"evidence_levels"`
	AnalysisFresh  bool     `json:"analysis_fresh"`
	SummaryOnly    bool     `json:"summary_only"`
	LiveDemo       bool     `json:"live_demo"`
}

func previewText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}
func summarizeIncident(v core.Incident) incidentSummary {
	result := incidentSummary{Incident: v, EvidenceCount: len(v.Evidence) + v.ArchivedEvidenceCount, SummaryOnly: true, LiveDemo: v.EvidenceLiveDemo}
	result.AnalysisFresh = analysisFresh(v)
	result.EvidenceArchives = nil
	levels := map[string]bool{}
	for _, level := range v.ArchivedEvidenceLevels {
		levels[level] = true
		result.EvidenceLevels = append(result.EvidenceLevels, level)
	}
	for _, e := range v.Evidence {
		if e.Source == "demo-live" {
			result.LiveDemo = true
		}
		if !levels[e.Severity] {
			result.EvidenceLevels = append(result.EvidenceLevels, e.Severity)
			levels[e.Severity] = true
		}
	}
	start := len(v.Evidence) - 3
	if start < 0 {
		start = 0
	}
	result.Evidence = append([]core.Evidence{}, v.Evidence[start:]...)
	for i := range result.Evidence {
		result.Evidence[i].Message = previewText(result.Evidence[i].Message, 1024)
	}
	result.Diagnosis = previewText(v.Diagnosis, 2048)
	result.ActionProposal = previewText(v.ActionProposal, 1024)
	result.RunbookRuns = append([]core.RunbookRun(nil), v.RunbookRuns...)
	for i := range result.RunbookRuns {
		result.RunbookRuns[i].Output = ""
	}
	result.Feedback = append([]core.Feedback(nil), v.Feedback...)
	for i := range result.Feedback {
		result.Feedback[i].Resolution = previewText(result.Feedback[i].Resolution, 512)
	}
	return result
}
func registerIncidentList(mux *http.ServeMux, s *core.Store) {
	mux.HandleFunc("GET /api/incidents", func(w http.ResponseWriter, r *http.Request) {
		items := s.ListPreviews()
		result := make([]incidentSummary, 0, len(items))
		for _, v := range items {
			result = append(result, summarizeIncident(v))
		}
		respond(w, http.StatusOK, result)
	})
}
