package main

import (
	"kiki-incident-ai/internal/knowledge"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKnowledgeSearchTokenIsReadOnlyAndRevocable(t *testing.T) {
	registry, e := openTokenRegistry(filepath.Join(t.TempDir(), "tokens.json"))
	if e != nil {
		t.Fatal(e)
	}
	item, key, e := registry.createWithPolicy("Terminal Lab", "knowledge-reader", nil)
	if e != nil {
		t.Fatal(e)
	}
	_, viewer, _ := registry.createWithPolicy("viewer", "viewer", nil)
	mux := http.NewServeMux()
	registerVectorKnowledge(mux, nil)
	registerTokenRoutes(mux, "root-test", registry)
	mux.HandleFunc("GET /api/nodes", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("DELETE /api/incidents/x", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	handler := apiAccess("root-test", registry, mux)
	req := func(method, path, token, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, tc := range []struct {
		method, path, token string
		code                int
	}{
		{"POST", "/api/v1/knowledge/search", "", 401},
		{"POST", "/api/v1/knowledge/search", key, 503},
		{"POST", "/api/v1/knowledge/search", viewer, 503},
		{"GET", "/api/nodes", key, 403},
		{"GET", "/api/tokens", key, 403},
		{"GET", "/api/session", key, 403},
		{"POST", "/api/v1/knowledge/sync", key, 403},
		{"GET", "/api/v1/knowledge/status", key, 403},
		{"DELETE", "/api/incidents/x", key, 403},
		{"POST", "/api/v1/knowledge/sync", viewer, 403},
		{"GET", "/api/v1/knowledge/status", viewer, 403},
		{"GET", "/api/v1/knowledge/status", "root-test", 200},
	} {
		if got := req(tc.method, tc.path, tc.token, `{}`); got != tc.code {
			t.Fatalf("%s %s: %d want %d", tc.method, tc.path, got, tc.code)
		}
	}
	if e = registry.revoke(item.ID); e != nil {
		t.Fatal(e)
	}
	if req("POST", "/api/v1/knowledge/search", key, `{}`) != 401 {
		t.Fatal("revoked search token works")
	}
	expires := time.Now().Add(time.Hour)
	expired, secret, _ := registry.createWithPolicy("expired", "knowledge-reader", &expires)
	registry.mu.Lock()
	for i := range registry.items {
		if registry.items[i].ID == expired.ID {
			past := time.Now().Add(-time.Hour)
			registry.items[i].ExpiresAt = &past
		}
	}
	registry.mu.Unlock()
	if req("POST", "/api/v1/knowledge/search", secret, `{}`) != 401 {
		t.Fatal("expired search token works")
	}
}

func TestKnowledgeQueryContractRejectsAmbiguousInput(t *testing.T) {
	service, e := knowledge.New(knowledge.Config{QdrantURL: "http://127.0.0.1:1", EmbeddingURL: "http://127.0.0.1:1/v1/embeddings", Collection: "test", Namespace: "test", Model: "test", Dimensions: 2}, func() []knowledge.Document { return nil })
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerVectorKnowledge(mux, service)
	for _, body := range []string{`{}`, `null`, `{"query":"q","limit":21}`, `{"query":"q","namespace":"other"}`, `{"query":"q"} {"query":"another"}`, strings.Repeat(" ", 17000) + `{"query":"q"}`} {
		r := httptest.NewRequest("POST", "/api/v1/knowledge/search", strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatalf("ambiguous request accepted: %d", w.Code)
		}
	}
}
