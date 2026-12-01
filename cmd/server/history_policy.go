package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"log"
	"net/http"
)

func registerHistoryPolicy(mux *http.ServeMux, store *core.Store, root string) {
	mux.HandleFunc("GET /api/node-work", func(w http.ResponseWriter, r *http.Request) {
		respond(w, http.StatusOK, store.NodeWorkStatus())
	})
	administrator := func(w http.ResponseWriter, r *http.Request) bool {
		if root != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
			return true
		}
		http.Error(w, "관리자 권한이 필요합니다.", http.StatusForbidden)
		return false
	}
	mux.HandleFunc("GET /api/history/policy", func(w http.ResponseWriter, r *http.Request) {
		archives, err := store.EventArchives()
		if err != nil {
			http.Error(w, "archive listing failed", 500)
			return
		}
		var size int64
		for _, a := range archives {
			size += a.Bytes
		}
		limit := store.Retention().ArchiveLimitBytes
		usedPercent := float64(size) * 100 / float64(limit)
		usage := fmt.Sprintf("원본 로그 보관 한도의 %.1f%% 사용 중입니다 (%.1f / %.1f MiB).", usedPercent, float64(size)/(1<<20), float64(limit)/(1<<20))
		level, message := "normal", ""
		if size >= limit {
			level = "critical"
			message = usage + " 보관 한도에 도달해 새 로그 수집이 중단될 수 있습니다."
		} else if size >= limit*core.EventArchiveWarningPercent/100 {
			level = "warning"
			message = usage
		}
		respond(w, 200, map[string]any{"events": store.Retention(), "archives": archives, "archive_bytes": size, "archive_percent": usedPercent, "archive_state": level, "archive_message": message, "node_work": store.NodeWorkStatus(), "evidence_archives": "이전 장애 근거는 압축 보존됩니다. 장애 상세의 전체 근거 조회에서 페이지별로 확인할 수 있습니다.", "inspection_limit": 1000, "observability_run_limit": 100, "incidents": "보존 · 미해결/완료 Incident와 복구 실행 이력은 자동 삭제하지 않습니다."})
	})
	mux.HandleFunc("GET /api/history/archives/cleanup-preview", func(w http.ResponseWriter, r *http.Request) {
		if !administrator(w, r) {
			return
		}
		plan, err := store.PreviewEventArchiveCleanup()
		if err != nil {
			http.Error(w, "로그 정리 대상을 확인하지 못했습니다.", http.StatusInternalServerError)
			return
		}
		respond(w, http.StatusOK, plan)
	})
	mux.HandleFunc("POST /api/history/archives/cleanup", func(w http.ResponseWriter, r *http.Request) {
		if !administrator(w, r) {
			return
		}
		var input struct {
			Revision string `json:"revision"`
			Confirm  bool   `json:"confirm"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !input.Confirm || input.Revision == "" {
			http.Error(w, "미리보기와 삭제 확인이 필요합니다.", http.StatusBadRequest)
			return
		}
		result, err := store.CleanEventArchives(input.Revision)
		switch {
		case errors.Is(err, core.ErrEventArchiveCleanupChanged):
			http.Error(w, "보관 파일 목록이나 사용량이 바뀌었습니다. 삭제 대상을 다시 확인하세요.", http.StatusConflict)
			return
		case err != nil:
			http.Error(w, "보관 파일 정리를 시작하지 못했습니다.", http.StatusInternalServerError)
			return
		}
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		log.Printf("event archive cleanup actor=%q removed=%d reclaimed_bytes=%d remaining_bytes=%d incomplete=%t", actor.ID, result.Removed, result.ReclaimedBytes, result.RemainingBytes, result.Incomplete)
		respond(w, http.StatusOK, result)
	})
	mux.HandleFunc("GET /api/history/archives/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !administrator(w, r) {
			return
		}
		file, err := store.OpenEventArchive(r.PathValue("name"))
		if err != nil {
			http.Error(w, "archive not found", 404)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			http.Error(w, "archive unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+info.Name()+"\"")
		http.ServeContent(w, r, info.Name(), info.ModTime(), file)
	})
}
