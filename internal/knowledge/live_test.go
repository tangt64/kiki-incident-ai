package knowledge

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt in: real Qdrant and local embedding model, never a deployed Incident API.
func TestLiveQdrantAndMultilingualEmbedding(t *testing.T) {
	if os.Getenv("KIKI_VECTOR_LIVE") != "1" {
		t.Skip("set KIKI_VECTOR_LIVE=1 for real local services")
	}
	config := Config{QdrantURL: os.Getenv("INCIDENT_QDRANT_URL"), QdrantKey: os.Getenv("INCIDENT_QDRANT_API_KEY"), EmbeddingURL: os.Getenv("INCIDENT_EMBEDDING_URL"), EmbeddingKey: os.Getenv("INCIDENT_EMBEDDING_API_KEY"), Model: "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2", Dimensions: 384, Collection: fmt.Sprintf("kb_test_%d", time.Now().UnixNano()), Namespace: "local-test"}
	now := time.Now().UTC()
	incidents := []core.Incident{
		{ID: "disk", Title: "디스크 용량 부족으로 쓰기 실패", Host: "node-a", Unit: "storage.service", Status: "resolved", Feedback: []core.Feedback{{At: now, Verified: true, Resolution: "디스크 공간이 가득 차 파일을 저장하지 못했습니다. 불필요한 캐시를 정리하고 저장 공간을 확보해 쓰기 동작을 검증했습니다. password=SECRET-MUST-NOT-LEAK"}}},
		{ID: "dns", Title: "DNS 이름 확인 실패", Host: "node-b", Unit: "network.service", Status: "resolved", Feedback: []core.Feedback{{At: now, Verified: true, Resolution: "도메인 이름을 IP 주소로 변환하지 못했습니다. DNS 서버 주소를 바로잡고 이름 해석을 확인했습니다."}}},
		{ID: "demo", Title: "실습 디스크", Host: "node-c", Status: "resolved", Demo: true, Feedback: []core.Feedback{{Verified: true, Resolution: "디스크"}}},
		{ID: "pending", Title: "검증 안된 사례", Host: "node-d", Status: "resolved", Feedback: []core.Feedback{{Resolution: "디스크"}}},
	}
	s, e := New(config, func() []Document { return Documents(incidents) })
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if e := s.client.q(ctx, "DELETE", "", nil, nil); e != nil {
			t.Error("test collection cleanup", e)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stats, e := s.Sync(ctx)
	if e != nil || stats.Documents != 2 || stats.Embedded < 2 {
		t.Fatal("initial index", stats, e)
	}
	stats, e = s.Sync(ctx)
	if e != nil || stats.Embedded != 0 || stats.Deleted != 0 {
		t.Fatal("incremental sync", stats, e)
	}
	result, e := s.Search(ctx, Query{Query: "저장 공간이 꽉 차서 파일을 쓰지 못해요", Limit: 2})
	if e != nil || len(result.Hits) != 2 || result.Hits[0].IncidentID != "disk" {
		t.Fatal("real Korean semantic search", result, e)
	}
	for _, h := range result.Hits {
		if strings.Contains(h.Excerpt, "SECRET-MUST") {
			t.Fatal("secret leaked")
		}
	}
	filtered, e := s.Search(ctx, Query{Query: "문제 해결", Host: "node-b", Unit: "network.service"})
	if e != nil || len(filtered.Hits) != 1 || filtered.Hits[0].IncidentID != "dns" {
		t.Fatal("metadata filter", filtered, e)
	}
	// Content change must hide old points before a sync or a restart.
	incidents[0].Feedback = append(incidents[0].Feedback, core.Feedback{At: now, Verified: true, Resolution: "새로운 디스크 정리 절차"})
	current, e := s.Search(ctx, Query{Query: "디스크", Host: "node-a"})
	if e != nil || len(current.Hits) != 0 {
		t.Fatal("stale version exposed", current, e)
	}
	stats, e = s.Sync(ctx)
	if e != nil || stats.Deleted == 0 || stats.Embedded == 0 {
		t.Fatal("version synchronization", stats, e)
	}
	current, e = s.Search(ctx, Query{Query: "디스크", Host: "node-a"})
	if e != nil || len(current.Hits) != 1 || current.Hits[0].Version != 2 {
		t.Fatal("new version", current, e)
	}
	// Reopened incidents are no longer validated resolved knowledge.
	incidents[0].Status = "open"
	current, e = s.Search(ctx, Query{Query: "디스크", Host: "node-a"})
	if e != nil || len(current.Hits) != 0 {
		t.Fatal("reopened incident exposed", current, e)
	}
	incidents = incidents[1:]
	restarted, e := New(config, func() []Document { return Documents(incidents) })
	if e != nil {
		t.Fatal(e)
	}
	current, e = restarted.Search(ctx, Query{Query: "디스크", Host: "node-a"})
	if e != nil || len(current.Hits) != 0 {
		t.Fatal("deleted source survived restart", current, e)
	}
	stats, e = restarted.Sync(ctx)
	if e != nil || stats.Documents != 1 || stats.Deleted == 0 {
		t.Fatal("delete propagation", stats, e)
	}
	// Another namespace shares physical storage without sharing search results or pruning.
	otherConfig := config
	otherConfig.Namespace = "other-tenant"
	other, e := New(otherConfig, func() []Document { return Documents(incidents) })
	if e != nil {
		t.Fatal(e)
	}
	current, e = other.Search(ctx, Query{Query: "DNS"})
	if e != nil || len(current.Hits) != 0 {
		t.Fatal("namespace leak", current, e)
	}
	if _, e = other.Sync(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Sync(ctx); e != nil {
		t.Fatal(e)
	}
	current, e = other.Search(ctx, Query{Query: "DNS"})
	if e != nil || len(current.Hits) != 1 {
		t.Fatal("other namespace was pruned", current, e)
	}
	// A failed embedding must not remove the previous index or return a fake match.
	before, e := restarted.existing(ctx)
	if e != nil {
		t.Fatal(e)
	}
	failedConfig := config
	failedConfig.EmbeddingURL = "http://127.0.0.1:1/v1/embeddings"
	failed, _ := New(failedConfig, func() []Document {
		d := Documents(incidents)
		extra := d[0]
		extra.ID = "changed:2"
		return []Document{extra}
	})
	if _, e = failed.Sync(ctx); e == nil {
		t.Fatal("unavailable embedding reported success")
	}
	after, e := restarted.existing(ctx)
	if e != nil || len(after) != len(before) {
		t.Fatal("failed sync removed previous points", e)
	}
	if _, e = failed.Search(ctx, Query{Query: "DNS"}); e == nil {
		t.Fatal("embedding outage silently fell back")
	}
	bad := config
	bad.Dimensions = 32
	wrong, _ := New(bad, func() []Document { return nil })
	if _, e = wrong.Sync(ctx); e == nil {
		t.Fatal("dimension mismatch silently accepted")
	}
	t.Logf("real services passed: Korean ranking, filters, redaction, versions, reopen/delete, restart, namespace and dimension checks")
}
