package main

import (
	"crypto/subtle"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
)

func registerHistoryPrune(mux *http.ServeMux, s *core.Store, root string) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if root != "" && subtle.ConstantTimeCompare([]byte(root), []byte(r.Header.Get("X-Incident-Token"))) == 1 {
			return true
		}
		http.Error(w, "administrator required", 403)
		return false
	}
	mux.HandleFunc("GET /api/settings/history/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if r.URL.Query().Get("include_empty") == "true" {
			respond(w, 200, s.RemovedNodeArchiveCandidates())
			return
		}
		respond(w, 200, s.RemovedNodeHistory())
	})
	type input struct {
		Options  core.PruneOptions `json:"options"`
		Token    string            `json:"token"`
		ExportID string            `json:"export_id"`
	}
	for _, op := range []string{"preview", "export", "apply"} {
		mux.HandleFunc("POST /api/settings/history/"+op, func(w http.ResponseWriter, r *http.Request) {
			if !admin(w, r) {
				return
			}
			var in input
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			d.DisallowUnknownFields()
			if d.Decode(&in) != nil {
				http.Error(w, "invalid prune request", 400)
				return
			}
			switch op {
			case "preview":
				p, e := s.PreviewPrune(in.Options)
				if e != nil {
					http.Error(w, e.Error(), 400)
					return
				}
				respond(w, 200, p)
			case "export":
				id, e := s.ExportPrune(in.Options, in.Token)
				if e != nil {
					http.Error(w, e.Error(), 409)
					return
				}
				respond(w, 200, map[string]string{"export_id": id, "message": "내보내기 백업이 저장되었습니다. 다운로드 후 정리를 적용하세요."})
			case "apply":
				actor := "administrator"
				if p, ok := r.Context().Value(principalKey{}).(issuedToken); ok {
					actor = p.Label + " (" + p.ID + ")"
				}
				a, e := s.ApplyPrune(in.Options, in.Token, in.ExportID, actor)
				if e != nil {
					http.Error(w, e.Error(), 409)
					return
				}
				respond(w, 200, a)
			}
		})
	}
	mux.HandleFunc("GET /api/settings/history/export/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		id := r.PathValue("id")
		f, e := s.OpenPruneExport(id)
		if e != nil {
			http.Error(w, "export not found", 404)
			return
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			http.Error(w, "export unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.tar.gz"`)
		http.ServeContent(w, r, id, info.ModTime(), f)
	})
}
