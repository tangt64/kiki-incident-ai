package main

import (
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"time"
)

type knowledgeEntry struct {
	ID         string            `json:"id"`
	IncidentID string            `json:"incident_id"`
	Version    int               `json:"version"`
	Title      string            `json:"title"`
	Host       string            `json:"host"`
	Address    string            `json:"address"`
	Unit       string            `json:"unit"`
	Verified   bool              `json:"verified"`
	Training   bool              `json:"training"`
	RAGState   string            `json:"rag_state"`
	Author     string            `json:"author"`
	VerifiedBy string            `json:"verified_by,omitempty"`
	At         time.Time         `json:"at"`
	Resolution string            `json:"resolution"`
	Diagnosis  string            `json:"diagnosis"`
	Evidence   []core.Evidence   `json:"evidence"`
	Runs       []core.RunbookRun `json:"runs"`
}

func registerKnowledge(mux *http.ServeMux, s *core.Store) {
	mux.HandleFunc("GET /api/knowledge", func(w http.ResponseWriter, r *http.Request) {
		addresses := map[string]string{}
		for _, n := range s.Nodes() {
			addresses[n.Host] = n.Address
		}
		entries := []knowledgeEntry{}
		for _, v := range s.List() {
			for i, f := range v.Feedback {
				by := ""
				if f.Verified {
					by = f.Engineer
				}
				evidence := v.Evidence
				if len(evidence) > 8 {
					evidence = evidence[len(evidence)-8:]
				}
				entries = append(entries, knowledgeEntry{ID: fmt.Sprintf("%s:%d", v.ID, i+1), IncidentID: v.ID, Version: i + 1, Title: v.Title, Host: v.Host, Address: addresses[v.Host], Unit: v.Unit, Verified: f.Verified, Training: core.TrainingKnowledge(v), RAGState: ragRow(v, i).Eligibility, Author: f.Engineer, VerifiedBy: by, At: f.At, Resolution: f.Resolution, Diagnosis: v.Diagnosis, Evidence: evidence, Runs: v.RunbookRuns})
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, entries)
	})
}
