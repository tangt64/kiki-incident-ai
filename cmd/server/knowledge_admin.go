package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
)

type ragEntry struct {
	ID              string                 `json:"id"`
	IncidentID      string                 `json:"incident_id"`
	Version         int                    `json:"version"`
	LatestVersion   int                    `json:"latest_version"`
	ControlRevision int                    `json:"control_revision"`
	Title           string                 `json:"title"`
	Host            string                 `json:"host"`
	Unit            string                 `json:"unit"`
	Author          string                 `json:"author"`
	At              time.Time              `json:"at"`
	Verified        bool                   `json:"verified"`
	CanVerify       bool                   `json:"can_verify"`
	Eligibility     string                 `json:"eligibility"`
	Control         *core.KnowledgeControl `json:"control,omitempty"`
}

func ragRow(v core.Incident, i int) ragEntry {
	state := "eligible"
	switch {
	case v.KnowledgeControl != nil && v.KnowledgeControl.Excluded:
		state = "excluded"
	case core.TrainingKnowledge(v):
		state = "training"
	case v.Status != "resolved":
		state = "unresolved"
	case !v.Feedback[i].Verified || strings.TrimSpace(v.Feedback[i].Resolution) == "":
		state = "unverified"
	case core.RAGKnowledgeIndex(v) != i:
		state = "superseded"
	}
	r := ragEntry{ID: fmt.Sprintf("%s:%d", v.ID, i+1), IncidentID: v.ID, Version: i + 1, LatestVersion: len(v.Feedback), Title: knowledge.Redact(v.Title), Host: knowledge.Redact(v.Host), Unit: knowledge.Redact(v.Unit), Author: knowledge.Redact(v.Feedback[i].Engineer), At: v.Feedback[i].At, Verified: v.Feedback[i].Verified, Eligibility: state}
	r.CanVerify = v.Status == "resolved" && !core.TrainingKnowledge(v)
	if v.KnowledgeControl != nil {
		c := *v.KnowledgeControl
		c.Reason = knowledge.Redact(c.Reason)
		c.UpdatedBy = knowledge.Redact(c.UpdatedBy)
		r.Control = &c
		r.ControlRevision = c.Revision
	}
	return r
}
func ragLookup(s *core.Store, id string) (core.Incident, int, bool) {
	p := strings.LastIndex(id, ":")
	if p < 1 {
		return core.Incident{}, 0, false
	}
	n, e := strconv.Atoi(id[p+1:])
	if e != nil || n < 1 {
		return core.Incident{}, 0, false
	}
	v, ok := s.Get(id[:p])
	return v, n - 1, ok && n <= len(v.Feedback) && fmt.Sprintf("%s:%d", v.ID, n) == id
}
func ragJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		respond(w, 400, map[string]string{"message": "올바른 관리 요청 JSON을 입력하세요"})
		return false
	}
	return true
}
func registerKnowledgeAdmin(mux *http.ServeMux, s *core.Store, v *knowledge.Service) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		p, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || p.Role != "admin" {
			http.Error(w, "RAG 관리는 관리자만 사용할 수 있습니다", 403)
			return "", false
		}
		return p.Label + " (" + p.ID + ")", true
	}
	mux.HandleFunc("GET /api/v1/knowledge/admin/documents", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		q := r.URL.Query()
		term := strings.ToLower(strings.TrimSpace(q.Get("q")))
		state := q.Get("state")
		valid := map[string]bool{"": true, "all": true, "eligible": true, "excluded": true, "training": true, "unresolved": true, "unverified": true, "superseded": true}
		offset, limit := 0, 25
		var err error
		if q.Has("offset") {
			offset, err = strconv.Atoi(q.Get("offset"))
			if err != nil {
				offset = -1
			}
		}
		if q.Has("limit") {
			limit, err = strconv.Atoi(q.Get("limit"))
			if err != nil {
				limit = -1
			}
		}
		if !valid[state] || len([]rune(term)) > 200 || offset < 0 || offset > 1000000 || limit < 1 || limit > 100 {
			respond(w, 400, map[string]string{"message": "검색어·상태·페이지 범위를 확인하세요"})
			return
		}
		rows := []ragEntry{}
		counts := map[string]int{"all": 0, "eligible": 0, "excluded": 0, "training": 0, "unresolved": 0, "unverified": 0, "superseded": 0}
		for _, incident := range s.List() {
			for i, f := range incident.Feedback {
				row := ragRow(incident, i)
				counts["all"]++
				counts[row.Eligibility]++
				if state != "" && state != "all" && row.Eligibility != state {
					continue
				}
				if term != "" && !strings.Contains(strings.ToLower(row.ID+" "+row.Title+" "+row.Host+" "+row.Unit+" "+knowledge.Redact(f.Resolution)), term) {
					continue
				}
				rows = append(rows, row)
			}
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].At.Equal(rows[j].At) {
				return rows[i].ID < rows[j].ID
			}
			return rows[i].At.After(rows[j].At)
		})
		total := len(rows)
		start := offset
		if start > total {
			start = total
		}
		end := start + limit
		if end > total {
			end = total
		}
		respond(w, 200, map[string]any{"items": rows[start:end], "total": total, "offset": offset, "limit": limit, "counts": counts})
	})
	mux.HandleFunc("GET /api/v1/knowledge/admin/documents/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		incident, i, ok := ragLookup(s, r.PathValue("id"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		doc := knowledge.DocumentForFeedback(incident, i)
		out := map[string]any{"entry": ragRow(incident, i), "document": doc, "index_configured": v != nil, "index_checked": false, "caution": "검색용 가림 처리 본문입니다. 원본 장애 기록과 기존 학습 모델은 수정·제외 시 자동 삭제되지 않습니다."}
		if v != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			index, e := v.Inspect(ctx, doc)
			out["index"] = index
			out["index_checked"] = e == nil
			if e != nil {
				out["index_error"] = "Vector DB 색인을 확인할 수 없습니다. 연결·동기화 상태를 확인하세요."
			}
		}
		respond(w, 200, out)
	})
	mutate := func(w http.ResponseWriter, r *http.Request, policy bool) {
		actor, ok := admin(w, r)
		if !ok {
			return
		}
		incident, _, ok := ragLookup(s, r.PathValue("id"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		var request struct {
			ExpectedVersion  int    `json:"expected_version"`
			ExpectedRevision int    `json:"expected_revision"`
			Excluded         *bool  `json:"excluded,omitempty"`
			Reason           string `json:"reason,omitempty"`
			Resolution       string `json:"resolution,omitempty"`
			Verified         *bool  `json:"verified,omitempty"`
			Reviewed         bool   `json:"reviewed,omitempty"`
		}
		if !ragJSON(w, r, &request) {
			return
		}
		var control *core.KnowledgeControl
		verified := false
		if policy {
			if request.Excluded == nil || request.Verified != nil || request.Resolution != "" || request.Reviewed {
				respond(w, 400, map[string]string{"message": "포함·제외 여부와 사유만 입력하세요"})
				return
			}
			control = &core.KnowledgeControl{Excluded: *request.Excluded, Reason: knowledge.Redact(request.Reason)}
		} else {
			if request.Verified == nil || !request.Reviewed || request.Excluded != nil || request.Reason != "" {
				respond(w, 400, map[string]string{"message": "새 버전의 검증 여부와 내용 검토 확인이 필요합니다"})
				return
			}
			verified = *request.Verified
		}
		err := s.UpdateKnowledge(incident.ID, request.ExpectedVersion, request.ExpectedRevision, actor, control, knowledge.Redact(request.Resolution), verified)
		if err != nil {
			code := 400
			if errors.Is(err, core.ErrKnowledgeConflict) {
				code = 409
			}
			if errors.Is(err, os.ErrNotExist) {
				code = 404
			}
			respond(w, code, map[string]string{"message": err.Error()})
			return
		}
		message := "새 지식 버전이 저장되었습니다. 동기화 후 색인을 확인하세요."
		if policy {
			message = "RAG 사용 설정이 저장되었습니다. 제외는 검색·새 학습 선정에 즉시 반영되며 색인 정리는 동기화 후 완료됩니다."
		}
		updated, _ := s.Get(incident.ID)
		respond(w, 200, map[string]any{"message": message, "sync_required": true, "knowledge_id": fmt.Sprintf("%s:%d", incident.ID, len(updated.Feedback))})
	}
	mux.HandleFunc("PUT /api/v1/knowledge/admin/documents/{id}/policy", func(w http.ResponseWriter, r *http.Request) { mutate(w, r, true) })
	mux.HandleFunc("POST /api/v1/knowledge/admin/documents/{id}/revisions", func(w http.ResponseWriter, r *http.Request) { mutate(w, r, false) })
}
