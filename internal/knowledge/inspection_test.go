package knowledge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDocumentInspectionReportsCurrentAndStaleWithoutVectors(t *testing.T) {
	var ids []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("request body")
		}
		filter := body["filter"].(map[string]any)["must"].([]any)
		if len(filter) != 2 || filter[0].(map[string]any)["key"] != "owner" || filter[1].(map[string]any)["key"] != "knowledge_id" || body["with_vector"] != false {
			t.Error("inspection scope", body)
		}
		points := []map[string]any{}
		for _, id := range ids {
			points = append(points, map[string]any{"id": id})
		}
		json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": points}})
	}))
	defer server.Close()
	s, e := New(Config{QdrantURL: server.URL, EmbeddingURL: server.URL, Collection: "kb", Namespace: "test", Model: "test", Dimensions: 2}, func() []Document { return nil })
	if e != nil {
		t.Fatal(e)
	}
	d := Document{ID: "case:1", Text: "verified text"}
	ids = []string{chunks(d, s.owner+"\n"+s.profile)[0].ID, "stale-profile-point"}
	got, e := s.Inspect(context.Background(), d)
	if e != nil || got.Stored != 2 || got.Current != 1 || got.Stale != 1 || got.Matches || !got.Chunks[0].Present {
		t.Fatal(got, e)
	}
	ids = ids[:1]
	got, e = s.Inspect(context.Background(), d)
	if e != nil || !got.Matches {
		t.Fatal(got, e)
	}
}
