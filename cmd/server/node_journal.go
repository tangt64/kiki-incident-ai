package main

import (
	"net/http"
	"strings"

	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
)

func registerNodeJournalRoute(mux *http.ServeMux, store *core.Store, targets *collector.TargetRegistry) {
	mux.HandleFunc("POST /api/nodes/{host}/journal-target", func(w http.ResponseWriter, r *http.Request) {
		host := r.PathValue("host")
		var node core.NodeStatus
		found := false
		for _, candidate := range store.Nodes() {
			if candidate.Registered && candidate.Host == host {
				node, found = candidate, true
				break
			}
		}
		if !found || node.Address == "" {
			http.Error(w, "주소가 있는 등록 노드가 필요합니다", http.StatusNotFound)
			return
		}
		var input struct {
			Scheme string `json:"scheme"`
			Port   int    `json:"port"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Scheme == "" {
			input.Scheme = "https"
		}
		if input.Port == 0 {
			input.Port = 19531
		}
		list, err := targets.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, target := range list {
			if strings.EqualFold(target.Host, node.Host) {
				respond(w, http.StatusOK, target)
				return
			}
		}
		target, err := targets.Add(collector.TargetInput{Name: node.Host, Address: node.Address, Host: node.Host, Scheme: input.Scheme, Port: input.Port})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, target)
	})
}
