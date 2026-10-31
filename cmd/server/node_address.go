package main

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"

	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
)

func registerNodeAddress(mux *http.ServeMux, store *core.Store, installer *nodeInstaller, targets *collector.TargetRegistry, root string) {
	mux.HandleFunc("PUT /api/nodes/{host}/address", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", http.StatusForbidden)
			return
		}
		host := r.PathValue("host")
		var input struct {
			Address string `json:"address"`
		}
		if !decode(w, r, &input) {
			return
		}
		var previous string
		found := false
		for _, node := range store.Nodes() {
			if node.Host == host && node.Registered {
				previous, found = node.Address, true
				break
			}
		}
		if !found {
			http.Error(w, "등록된 노드를 찾을 수 없습니다", http.StatusNotFound)
			return
		}
		installer.mu.Lock()
		defer installer.mu.Unlock()
		if installer.jobs[host].Status == "running" {
			http.Error(w, "노드 설치가 진행 중입니다. 완료 후 주소를 변경하세요", http.StatusConflict)
			return
		}
		if err := targets.UpdateHostAddress(host, input.Address); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		node, err := store.UpdateNodeAddress(host, input.Address)
		if err != nil {
			if previous != input.Address {
				_ = targets.UpdateHostAddress(host, previous)
			}
			status := http.StatusBadRequest
			if errors.Is(err, os.ErrNotExist) {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		respond(w, http.StatusOK, node)
	})
}
