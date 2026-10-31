package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
)

func vectorConfigFromEnv() (knowledge.Config, bool, error) {
	c := knowledge.Config{QdrantURL: os.Getenv("INCIDENT_QDRANT_URL"), QdrantKey: os.Getenv("INCIDENT_QDRANT_API_KEY"), EmbeddingURL: os.Getenv("INCIDENT_EMBEDDING_URL"), EmbeddingKey: os.Getenv("INCIDENT_EMBEDDING_API_KEY"), Model: os.Getenv("INCIDENT_EMBEDDING_MODEL"), Collection: os.Getenv("INCIDENT_QDRANT_COLLECTION"), Namespace: os.Getenv("INCIDENT_KNOWLEDGE_NAMESPACE"), QueryPrefix: os.Getenv("INCIDENT_EMBEDDING_QUERY_PREFIX"), DocumentPrefix: os.Getenv("INCIDENT_EMBEDDING_DOCUMENT_PREFIX")}
	if c.QdrantURL == "" && c.EmbeddingURL == "" {
		return c, false, nil
	}
	c.Revision = os.Getenv("INCIDENT_EMBEDDING_REVISION")
	if c.Collection == "" {
		c.Collection = "incident_knowledge_v1"
	}
	if c.Namespace == "" {
		c.Namespace = "incident-ai"
	}
	n, e := strconv.Atoi(os.Getenv("INCIDENT_EMBEDDING_DIMENSIONS"))
	if e != nil {
		return c, true, errors.New("INCIDENT_EMBEDDING_DIMENSIONS를 설정하세요")
	}
	c.Dimensions = n
	return c, true, c.Validate()
}
func openVectorKnowledge(ctx context.Context, s *core.Store) (*knowledge.Service, error) {
	c, enabled, e := vectorConfigFromEnv()
	if e != nil || !enabled {
		return nil, e
	}
	v, e := knowledge.New(c, func() []knowledge.Document { return knowledge.Documents(s.List()) })
	if e != nil {
		return nil, e
	}
	interval := time.Minute
	if raw := os.Getenv("INCIDENT_KNOWLEDGE_SYNC_INTERVAL"); raw != "" {
		interval, e = time.ParseDuration(raw)
		if e != nil || interval < 10*time.Second || interval > 24*time.Hour {
			return nil, errors.New("지식 동기화 주기는 10s..24h입니다")
		}
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			job, cancel := context.WithTimeout(ctx, 5*time.Minute)
			_, err := v.Sync(job)
			cancel()
			if err != nil && !errors.Is(err, knowledge.ErrBusy) && ctx.Err() == nil {
				log.Printf("knowledge vector sync: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return v, nil
}
func registerVectorKnowledge(mux *http.ServeMux, v *knowledge.Service) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		p, ok := r.Context().Value(principalKey{}).(issuedToken)
		if !ok || p.Role != "admin" {
			http.Error(w, "관리자 역할이 필요합니다", 403)
			return false
		}
		return true
	}
	unavailable := func(w http.ResponseWriter) bool {
		if v == nil {
			respond(w, 503, map[string]string{"code": "knowledge_not_configured", "message": "Vector DB와 임베딩 서버를 먼저 설정하세요"})
			return true
		}
		return false
	}
	mux.HandleFunc("GET /api/v1/knowledge/status", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if v == nil {
			respond(w, 200, map[string]any{"enabled": false})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		e := v.Health(ctx)
		respond(w, 200, map[string]any{"enabled": true, "ready": e == nil, "configuration": v.ConfigInfo(), "sync": v.Status()})
	})
	mux.HandleFunc("POST /api/v1/knowledge/sync", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) || unavailable(w) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		status, e := v.Sync(ctx)
		if errors.Is(e, knowledge.ErrBusy) {
			respond(w, 409, map[string]string{"code": "index_busy", "message": e.Error()})
			return
		}
		if e != nil {
			respond(w, 503, map[string]string{"code": "index_unavailable", "message": e.Error()})
			return
		}
		respond(w, 200, status)
	})
	mux.HandleFunc("POST /api/v1/knowledge/search", func(w http.ResponseWriter, r *http.Request) {
		if unavailable(w) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		var q knowledge.Query
		if e := d.Decode(&q); e != nil {
			respond(w, 400, map[string]string{"code": "invalid_query", "message": "올바른 검색 JSON을 입력하세요"})
			return
		}
		if d.Decode(new(any)) != io.EOF {
			respond(w, 400, map[string]string{"code": "invalid_query", "message": "하나의 검색 요청만 허용합니다"})
			return
		}
		if e := q.Validate(); e != nil {
			respond(w, 400, map[string]string{"code": "invalid_query", "message": e.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		result, e := v.Search(ctx, q)
		if e != nil {
			respond(w, 503, map[string]string{"code": "search_unavailable", "message": e.Error()})
			return
		}
		respond(w, 200, result)
	})
}
