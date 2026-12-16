package main

import (
	"net/http"

	"kiki-incident-ai/internal/core"
)

func registerAgentFeed(mux *http.ServeMux, s *core.Store, status func() any, crew ...*conversationCoordinator) {
	mux.HandleFunc("GET /api/agent/feed", func(w http.ResponseWriter, r *http.Request) {
		cursor := r.URL.Query().Get("after")
		if len(cursor) > 128 {
			http.Error(w, "invalid cursor", 400)
			return
		}
		host := r.URL.Query().Get("host")
		if len(host) > 253 {
			http.Error(w, "invalid host", 400)
			return
		}
		view := r.URL.Query().Get("view")
		if view == "crew" && len(crew) > 0 {
			crew[0].crewFeed(w)
			return
		}
		if view != "" && view != "all" && view != "questions" {
			http.Error(w, "invalid conversation view", 400)
			return
		}
		all := s.RecentAgentMessages(60, host)
		if view == "questions" {
			all = s.RecentQuestionMessages(100, host)
		}
		messages := all
		reset := true
		if cursor != "" {
			for i, m := range all {
				if m.ID == cursor {
					messages = all[i+1:]
					reset = false
					break
				}
			}
		}
		if len(all) > 0 {
			cursor = all[len(all)-1].ID
		} else {
			cursor = ""
		}
		respond(w, 200, map[string]any{"messages": messages, "cursor": cursor, "reset": reset, "total": len(all), "status": status()})
	})
}
