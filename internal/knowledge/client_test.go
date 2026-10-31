package knowledge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddingValidationAndSanitizedErrors(t *testing.T) {
	for _, body := range []string{`{"data":[]}`, `{"data":[{"index":0,"embedding":[0,0]}]}`, `{"data":[{"index":2,"embedding":[1,0]}]}`, `{"data":[{"index":0,"embedding":[1]}]}`, `{"data":[{"index":0,"embedding":[1,0]},{"index":0,"embedding":[1,0]}]}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		c := newClient(Config{EmbeddingURL: server.URL, Dimensions: 2})
		if _, e := c.embed(context.Background(), []string{"text"}, false); e == nil {
			t.Fatal("accepted malformed vectors", body)
		}
		server.Close()
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "API_KEY=NEVER-EXPOSE", 500) }))
	defer server.Close()
	_, e := newClient(Config{EmbeddingURL: server.URL, Dimensions: 2}).embed(context.Background(), []string{"q"}, true)
	if e == nil || strings.Contains(e.Error(), "NEVER") {
		t.Fatal("upstream error leaked", e)
	}
}
func TestEmbeddingResponseReorderingAndPrefixes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		if req["input"].([]any)[0] != "query: 가림" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("embedding request mismatch")
		}
		w.Write([]byte(`{"data":[{"index":1,"embedding":[0,1]},{"index":0,"embedding":[1,0]}]}`))
	}))
	defer server.Close()
	vectors, e := newClient(Config{EmbeddingURL: server.URL, EmbeddingKey: "test", Dimensions: 2, QueryPrefix: "query: "}).embed(context.Background(), []string{"가림", "two"}, true)
	if e != nil || vectors[0][0] != 1 {
		t.Fatal("response order not normalized", e)
	}
}
func TestQueryAndConfigBoundaries(t *testing.T) {
	for _, q := range []Query{{Query: " "}, {Query: "ok", Limit: 21}, {Query: strings.Repeat("한", 2001)}, {Query: "ok", MinScore: func() *float64 { v := 1.1; return &v }()}} {
		if q.Validate() == nil {
			t.Fatal("invalid query accepted")
		}
	}
	for _, raw := range []string{"file:///tmp/db", "http://user:pass@db", "http://db?q=secret"} {
		c := Config{QdrantURL: raw, EmbeddingURL: "http://model/v1/embeddings", Collection: "kb", Namespace: "test", Model: "m", Dimensions: 2}
		if c.Validate() == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
}

func TestEmbeddingRedirectDoesNotForwardCredentials(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed = true; w.Write([]byte(`{"data":[]}`)) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	_, e := newClient(Config{EmbeddingURL: origin.URL, EmbeddingKey: "private-key", Dimensions: 2}).embed(context.Background(), []string{"q"}, true)
	if e == nil || followed {
		t.Fatal("redirect forwarded credentials")
	}
}
