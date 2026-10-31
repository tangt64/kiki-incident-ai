package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSyncReusesTextWithoutMergingProvenanceOrCrossingProfiles(t *testing.T) {
	type savedPoint struct {
		ID      string            `json:"id"`
		Vector  []float64         `json:"vector"`
		Payload map[string]string `json:"payload"`
	}
	points := map[string]savedPoint{}
	inputs := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/embed":
			var body struct {
				Input []string `json:"input"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			inputs = append(inputs, body.Input...)
			data := []any{}
			for i := range body.Input {
				data = append(data, map[string]any{"index": i, "embedding": []float64{1, 0}})
			}
			json.NewEncoder(w).Encode(map[string]any{"data": data})
		case strings.HasSuffix(r.URL.Path, "/points/scroll"):
			var body struct {
				Filter struct {
					Must []struct {
						Key   string `json:"key"`
						Match struct {
							Value string `json:"value"`
						} `json:"match"`
					} `json:"must"`
				} `json:"filter"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			out := []any{}
			for _, p := range points {
				if p.Payload["owner"] == body.Filter.Must[0].Match.Value {
					out = append(out, map[string]any{"id": p.ID})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": out}})
		case strings.HasSuffix(r.URL.Path, "/points"):
			var body struct {
				Points []savedPoint `json:"points"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			for _, p := range body.Points {
				points[p.ID] = p
			}
			w.Write([]byte(`{"result":{}}`))
		default:
			w.Write([]byte(`{"result":{"config":{"params":{"vectors":{"size":2,"distance":"Cosine"}}}}}`))
		}
	}))
	defer server.Close()
	docs := []Document{}
	for i := 0; i < 20; i++ {
		docs = append(docs, Document{ID: fmt.Sprintf("case-%d:1", i), IncidentID: fmt.Sprintf("case-%d", i), Text: "same approved text", Version: 1})
	}
	cfg := Config{QdrantURL: server.URL, EmbeddingURL: server.URL + "/embed", Collection: "kb", Namespace: "one", Model: "test", Dimensions: 2}
	s, e := New(cfg, func() []Document { return docs })
	if e != nil {
		t.Fatal(e)
	}
	stats, e := s.Sync(context.Background())
	if e != nil || stats.Embedded != 20 || stats.EmbeddingInputs != 1 || stats.ReusedEmbeddings != 19 || len(inputs) != 1 || len(points) != 20 {
		t.Fatal("duplicate inference or merged sources", stats, e, len(inputs), len(points))
	}
	seen := map[string]bool{}
	for _, p := range points {
		if len(p.Vector) != 2 {
			t.Fatal("missing reused vector")
		}
		seen[p.Payload["knowledge_id"]] = true
	}
	if len(seen) != 20 {
		t.Fatal("provenance lost")
	}
	stats, e = s.Sync(context.Background())
	if e != nil || stats.Embedded != 0 || len(inputs) != 1 {
		t.Fatal("unchanged points recomputed")
	}
	cfg.Namespace = "two"
	cfg.DocumentPrefix = "different: "
	other, _ := New(cfg, func() []Document { return docs })
	stats, e = other.Sync(context.Background())
	if e != nil || stats.EmbeddingInputs != 1 || len(inputs) != 2 || inputs[1] != "different: same approved text" || len(points) != 40 {
		t.Fatal("cache crossed a namespace/profile", stats, e, inputs)
	}
}
