package main

import (
	"context"
	"encoding/json"
	"io"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
	"kiki-incident-ai/internal/securitypatch"
	"net/http"
	"strconv"
	"time"
)

func registerSecurityInspections(mux *http.ServeMux, store *core.Store, worker *securitypatch.Service) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		p, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || p.Role != "admin" {
			http.Error(w, "관리자 역할이 필요합니다", 403)
			return false
		}
		return true
	}
	decode := func(w http.ResponseWriter, r *http.Request, v any) bool {
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
			http.Error(w, "invalid inspection request", 400)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/security-inspection/scans", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		offset, limit := 0, 25
		for key, values := range q {
			if (key != "offset" && key != "limit") || len(values) != 1 {
				http.Error(w, "invalid history page", 400)
				return
			}
		}
		var e error
		if q.Has("offset") {
			offset, e = strconv.Atoi(q.Get("offset"))
			if e != nil {
				http.Error(w, "invalid offset", 400)
				return
			}
		}
		if q.Has("limit") {
			limit, e = strconv.Atoi(q.Get("limit"))
			if e != nil {
				http.Error(w, "invalid limit", 400)
				return
			}
		}
		if offset < 0 || offset > 100000 || limit < 1 || limit > 50 {
			http.Error(w, "invalid history page", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		b, e := worker.InspectionHistory(ctx, offset, limit)
		if e != nil {
			http.Error(w, "검사 이력 작업기 연결을 확인하세요", 503)
			return
		}
		var data struct {
			Total  int              `json:"total"`
			Offset int              `json:"offset"`
			Limit  int              `json:"limit"`
			Jobs   []map[string]any `json:"jobs"`
		}
		if json.Unmarshal(b, &data) != nil {
			http.Error(w, "invalid history response", 502)
			return
		}
		for _, job := range data.Jobs {
			id, _ := job["id"].(string)
			binding, bound := store.SecurityScanRecord(id)
			incidents := []map[string]any{}
			eligible := map[string]bool{}
			verified := map[string]bool{}
			ids := binding.IncidentIDs
			if len(ids) > 20 {
				ids = ids[:20]
			}
			for _, incidentID := range ids {
				v, ok := store.Get(incidentID)
				if !ok {
					continue
				}
				eligible[v.ID] = v.Status == "resolved" && v.SecurityRule != nil && v.SecurityRule.LastResult == "pass" && v.SecurityRule.LastScanID == id
				index := core.RAGKnowledgeIndex(v)
				verified[v.ID] = eligible[v.ID] && index >= 0
				resolution := ""
				if index >= 0 {
					resolution = knowledge.Redact(v.Feedback[index].Resolution)
				}
				runes := []rune(resolution)
				truncated := len(runes) > 1000
				if truncated {
					resolution = string(runes[:1000])
				}
				incidents = append(incidents, map[string]any{"id": v.ID, "title": v.Title, "status": v.Status, "resolution": resolution, "resolution_truncated": truncated, "knowledge_verified": core.RAGKnowledgeIndex(v) >= 0})
			}
			job["collection"] = map[string]any{"collected": bound && binding.Collected, "incident_ids": ids, "incident_count": len(binding.IncidentIDs), "incidents_truncated": len(binding.IncidentIDs) > 20, "current_incidents": incidents, "knowledge_eligible": eligible, "knowledge_verified": verified}
		}
		respond(w, 200, data)
	})
	mux.HandleFunc("GET /api/security-inspection/targets", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		b, e := worker.InspectionTargets(ctx)
		if e != nil {
			respond(w, 503, map[string]string{"error": "검사 작업기 미설정 또는 연결 실패"})
			return
		}
		respond(w, 200, b)
	})
	mux.HandleFunc("POST /api/security-inspection/scans", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var in struct {
			NodeID string `json:"nodeId"`
		}
		if !decode(w, r, &in) {
			return
		}
		nodeID, ok := store.SecurityNodeIdentity(in.NodeID)
		if !ok {
			http.Error(w, "등록된 노드가 필요합니다", 409)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		// 읽기 전용 검사도 기존 노드 변경 작업과 시작 시점에 충돌하지 않도록 한다.
		release, e := store.AcquireNodeWork(ctx, in.NodeID, "openscap-readonly", "openscap")
		if e != nil {
			http.Error(w, "노드 작업 중", 409)
			return
		}
		defer release()
		b, e := worker.StartInspection(ctx, in.NodeID)
		if e != nil {
			http.Error(w, "검사 시작 실패: 작업기 설정·등록 대상·실행 중 작업을 확인하세요", 409)
			return
		}
		var job struct {
			ID     string `json:"id"`
			NodeID string `json:"nodeId"`
		}
		if json.Unmarshal(b, &job) != nil || job.NodeID != in.NodeID {
			http.Error(w, "invalid scan receipt", 502)
			return
		}
		if e = store.BindSecurityScan(job.ID, in.NodeID, nodeID); e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		respond(w, 202, b)
	})
	mux.HandleFunc("GET /api/security-inspection/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		b, e := worker.InspectionResult(ctx, r.PathValue("id"))
		if e != nil {
			http.Error(w, "검사 결과 조회 실패", 409)
			return
		}
		respond(w, 200, b)
	})
	mux.HandleFunc("POST /api/security-inspection/scans/{id}/collect", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var in struct{}
		if !decode(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		b, e := worker.InspectionResult(ctx, r.PathValue("id"))
		if e != nil {
			http.Error(w, "검사 결과 조회 실패", 409)
			return
		}
		var scan core.SecurityScan
		if json.Unmarshal(b, &scan) != nil || scan.ID != r.PathValue("id") {
			http.Error(w, "invalid scan result", 502)
			return
		}
		ids, e := store.CollectSecurityScan(scan)
		if e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		eligible := map[string]bool{}
		for _, id := range ids {
			v, found := store.Get(id)
			eligible[id] = found && v.Status == "resolved" && v.SecurityRule != nil && v.SecurityRule.LastResult == "pass" && v.SecurityRule.LastScanID == scan.ID
		}
		respond(w, 200, map[string]any{"scan_id": scan.ID, "incident_ids": ids, "knowledge_eligible": eligible})
	})
	mux.HandleFunc("POST /api/security-inspection/knowledge", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var in struct {
			IncidentID string `json:"incident_id"`
			ScanID     string `json:"scan_id"`
			Resolution string `json:"resolution"`
		}
		if !decode(w, r, &in) {
			return
		}
		actor := r.Context().Value(principalKey{}).(issuedToken)
		if e := store.VerifySecurityKnowledge(in.IncidentID, in.ScanID, in.Resolution, actor.ID); e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		respond(w, 200, map[string]any{"verified": true, "rag_eligible": true, "incident_id": in.IncidentID})
	})
}
