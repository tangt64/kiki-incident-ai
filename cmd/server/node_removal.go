package main

import (
	"crypto/subtle"
	"errors"
	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
	"net/http"
	"os"
)

func registerNodeRemoval(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, installer *nodeInstaller, targets *collector.TargetRegistry, runbooks *runbookService, observability *observabilityExecutor, root string) {
	mux.HandleFunc("DELETE /api/nodes/{host}", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return
		}
		host := r.PathValue("host")
		// Hold execution gates while removing the target. Requests must revalidate after entering a gate.
		for _, gate := range []chan struct{}{runbooks.workflow, runbooks.busy, observability.busy} {
			for slot := 0; slot < cap(gate); slot++ {
				select {
				case gate <- struct{}{}:
					defer func(ch chan struct{}) { <-ch }(gate)
				default:
					http.Error(w, "원격 작업이 진행 중입니다. 작업 완료 후 노드를 제거하세요", 409)
					return
				}
			}
		}
		installer.mu.Lock()
		defer installer.mu.Unlock()
		if installer.jobs[host].Status == "running" {
			http.Error(w, "이 노드의 설치가 진행 중입니다. 완료 후 제거하세요", 409)
			return
		}
		for _, run := range runbooks.agentRuntime.snapshot() {
			if run.Host == host && run.State == "running" {
				http.Error(w, "이 노드에서 원격 실행 중입니다. 완료 후 제거하세요", 409)
				return
			}
		}
		if err := store.RemoveNode(host); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.Error(w, "노드를 찾을 수 없습니다", 404)
			} else {
				http.Error(w, err.Error(), 500)
			}
			return
		}
		warnings := []string{}
		if err := credentials.remove(host); err != nil {
			warnings = append(warnings, "SSH 설정 정리 실패: "+err.Error())
		}
		if err := targets.RemoveHost(host); err != nil {
			warnings = append(warnings, "journal 대상 정리 실패: "+err.Error())
		}
		if job, ok := installer.jobs[host]; ok {
			job.Status = "removed"
			job.Message = "노드 제거 · 주기 수집 중지"
			installer.jobs[host] = job
			if err := installer.saveLocked(); err != nil {
				warnings = append(warnings, "설치·수집 상태 저장 실패: "+err.Error())
			}
		}
		respond(w, 200, map[string]any{"deleted": true, "warnings": warnings})
	})
}
