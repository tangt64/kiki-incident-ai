package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
)

type principalKey struct{}

func apiAccess(root string, tokens *tokenRegistry, next http.Handler, accounts ...*userRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var users *userRegistry
		if len(accounts) > 0 {
			users = accounts[0]
		}
		if users != nil && users.publicAuth(w, r) {
			return
		}
		given := r.Header.Get("X-Incident-Token")
		actor := issuedToken{ID: "root", Label: "root-admin", Role: "admin"}
		csrf := ""
		cookieAuth := false
		if given == "" && users != nil {
			var ok bool
			actor, csrf, ok = users.session(r)
			if !ok {
				http.Error(w, "로그인하거나 API 토큰을 입력하세요.", 401)
				return
			}
			cookieAuth = true
			if r.Method != "GET" && r.Method != "HEAD" && !validCSRF(r, csrf) {
				http.Error(w, "로그인 세션을 갱신한 뒤 다시 시도하세요.", 403)
				return
			}
		} else if root == "" || subtle.ConstantTimeCompare([]byte(given), []byte(root)) != 1 {
			var ok bool
			actor, ok = tokens.identity(given)
			if !ok {
				http.Error(w, "valid X-Incident-Token required", 401)
				return
			}
		}
		knowledgeSearch := r.URL.Path == "/api/v1/knowledge/search" && r.Method == "POST"
		if actor.Role == "knowledge-reader" && !knowledgeSearch {
			http.Error(w, "이 토큰은 공통 지식 검색만 허용합니다", 403)
			return
		}
		if actor.Role == "viewer" && r.Method != "GET" && r.Method != "HEAD" && !knowledgeSearch {
			http.Error(w, "조회자 토큰으로 변경·실행할 수 없습니다", 403)
			return
		}
		changing := r.Method != "GET" && r.Method != "HEAD"
		clusterManagement := strings.HasPrefix(r.URL.Path, "/api/clusters") && !strings.HasSuffix(r.URL.Path, "/diagnostics")
		adminManagement := strings.HasPrefix(r.URL.Path, "/api/users") || strings.HasPrefix(r.URL.Path, "/api/settings") || strings.HasPrefix(r.URL.Path, "/api/tokens") || strings.HasPrefix(r.URL.Path, "/api/collectors") || clusterManagement || (strings.HasPrefix(r.URL.Path, "/api/nodes") && !strings.HasSuffix(r.URL.Path, "/inspect"))
		adminManagement = adminManagement || strings.HasSuffix(r.URL.Path, "/authorize-auto")
		if changing && adminManagement && actor.Role != "admin" {
			http.Error(w, "관리자 역할이 필요한 관리 작업입니다", 403)
			return
		}
		r = r.Clone(context.WithValue(r.Context(), principalKey{}, actor))
		r.Header = r.Header.Clone()
		operation := strings.HasPrefix(r.URL.Path, "/api/incidents/") || strings.HasPrefix(r.URL.Path, "/api/tasks/") || strings.HasPrefix(r.URL.Path, "/api/generated-tasks/") || r.URL.Path == "/api/observability/plan" || r.URL.Path == "/api/observability/check" || r.URL.Path == "/api/observability/execute"
		if actor.Role == "admin" || actor.Role == "operator" && operation {
			r.Header.Set("X-Incident-Token", root)
		}
		if r.URL.Path == "/api/session" && r.Method == "GET" {
			respond(w, 200, map[string]any{"id": actor.ID, "label": actor.Label, "role": actor.Role, "expires_at": actor.ExpiresAt, "user_login": cookieAuth, "csrf_token": csrf})
			return
		}
		// Service-profile routes derive approval identity from principalKey and
		// accept a strict reviewed-target schema, without legacy engineer fields.
		if r.Method == "POST" && !strings.HasPrefix(r.URL.Path, "/api/service-profiles/") && (strings.HasSuffix(r.URL.Path, "/approve") || strings.HasSuffix(r.URL.Path, "/authorize-auto") || strings.HasSuffix(r.URL.Path, "/learn") || strings.HasSuffix(r.URL.Path, "/feedback")) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024+1))
			if err != nil || len(body) > 1024*1024 {
				http.Error(w, "invalid approval body", 400)
				return
			}
			var fields map[string]any
			if json.Unmarshal(body, &fields) != nil || fields == nil {
				http.Error(w, "invalid approval body", 400)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/authorize-auto") {
				fields["operator"] = actor.Label + " (" + actor.ID + ")"
			} else {
				fields["engineer"] = actor.Label + " (" + actor.ID + ")"
			}
			body, _ = json.Marshal(fields)
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			log.Printf("API actor=%s role=%s method=%s path=%s", actor.ID, actor.Role, r.Method, r.URL.Path)
		}
		next.ServeHTTP(w, r)
	})
}
func canReadMonitoring(r *http.Request, root string) bool {
	if root != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
		return true
	}
	_, ok := r.Context().Value(principalKey{}).(issuedToken)
	return ok
}
