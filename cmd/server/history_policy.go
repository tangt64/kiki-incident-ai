package main

import (
	"crypto/subtle"
	"kiki-incident-ai/internal/core"
	"net/http"
)

func registerHistoryPolicy(mux *http.ServeMux, store *core.Store, root string) {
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
		level, message := "normal", ""
		if size >= limit {
			level = "critical"
			message = "원본 로그 보관 한도에 도달해 새 로그 수집이 중단될 수 있습니다. 보관 파일을 내보내고 서버의 보관 공간을 정리하세요."
		} else if size >= limit*8/10 {
			level = "warning"
			message = "원본 로그 보관 공간이 80% 이상 사용됐습니다. 보관 파일을 내보내고 공간을 확보하세요."
		}
		respond(w, 200, map[string]any{"events": store.Retention(), "archives": archives, "archive_bytes": size, "archive_state": level, "archive_message": message, "node_work": store.NodeWorkStatus(), "evidence_archives": "이전 장애 근거는 압축 보존됩니다. 장애 상세의 전체 근거 조회에서 페이지별로 확인할 수 있습니다.", "inspection_limit": 1000, "observability_run_limit": 100, "incidents": "보존 · 미해결/완료 Incident와 복구 실행 이력은 자동 삭제하지 않습니다."})
	})
	mux.HandleFunc("GET /api/history/archives/{name}", func(w http.ResponseWriter, r *http.Request) {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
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
