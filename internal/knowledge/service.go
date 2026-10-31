package knowledge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

type Service struct {
	client         *httpClient
	source         func() []Document
	profile, owner string
	syncMu         sync.Mutex
	statusMu       sync.Mutex
	status         SyncStatus
	searchSlots    chan struct{}
}
type SyncStatus struct {
	Running          bool       `json:"running"`
	LastSuccess      *time.Time `json:"last_success,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	Documents        int        `json:"documents"`
	Chunks           int        `json:"chunks"`
	Embedded         int        `json:"embedded"`
	Deleted          int        `json:"deleted"`
	EmbeddingInputs  int        `json:"embedding_inputs"`
	ReusedEmbeddings int        `json:"reused_embeddings"`
}

func New(config Config, source func() []Document) (*Service, error) {
	if e := config.Validate(); e != nil {
		return nil, e
	}
	profile := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("v1/chunk120-24/redact1/%s/%s/%d/%s/%s", config.Model, config.Revision, config.Dimensions, config.QueryPrefix, config.DocumentPrefix))))
	return &Service{client: newClient(config), source: source, profile: profile, owner: "incident-ai-kb:" + config.Namespace, searchSlots: make(chan struct{}, 4)}, nil
}
func (s *Service) Status() SyncStatus { s.statusMu.Lock(); defer s.statusMu.Unlock(); return s.status }
func (s *Service) ConfigInfo() map[string]any {
	return map[string]any{"model": s.client.config.Model, "revision": s.client.config.Revision, "dimensions": s.client.config.Dimensions, "collection": s.client.config.Collection, "namespace": s.client.config.Namespace, "profile": s.profile}
}
func (s *Service) Health(ctx context.Context) error {
	if e := s.client.collection(ctx, false); e != nil {
		return e
	}
	_, e := s.client.embed(ctx, []string{"지식 검색 연결 점검"}, true)
	return e
}

type point struct {
	ID      string `json:"id"`
	Payload struct {
		Owner   string `json:"owner"`
		Profile string `json:"profile"`
	} `json:"payload"`
}

func match(key string, value any) map[string]any {
	return map[string]any{"key": key, "match": map[string]any{"value": value}}
}
func (s *Service) ownerFilter() map[string]any {
	return map[string]any{"must": []any{match("owner", s.owner)}}
}
func (s *Service) existing(ctx context.Context) (map[string]bool, error) {
	return s.existingFiltered(ctx, s.ownerFilter())
}
func (s *Service) existingFiltered(ctx context.Context, filter map[string]any) (map[string]bool, error) {
	out := map[string]bool{}
	var offset any
	for {
		body := map[string]any{"limit": 256, "filter": filter, "with_payload": false, "with_vector": false}
		if offset != nil {
			body["offset"] = offset
		}
		var response struct {
			Result struct {
				Points []point         `json:"points"`
				Next   json.RawMessage `json:"next_page_offset"`
			} `json:"result"`
		}
		if e := s.client.q(ctx, "POST", "/points/scroll", body, &response); e != nil {
			return nil, e
		}
		for _, p := range response.Result.Points {
			out[p.ID] = true
		}
		if len(out) > 50000 {
			return nil, errors.New("색인 청크 50000개 한도를 초과했습니다")
		}
		if len(response.Result.Next) == 0 || string(response.Result.Next) == "null" {
			break
		}
		var next any
		if json.Unmarshal(response.Result.Next, &next) != nil {
			return nil, ErrUnavailable
		}
		if _, ok := next.(string); !ok {
			return nil, ErrUnavailable
		}
		if next == offset {
			return nil, ErrUnavailable
		}
		offset = next
	}
	return out, nil
}
func (s *Service) snapshot() map[string]chunk {
	out := map[string]chunk{}
	for _, d := range s.source() {
		for _, c := range chunks(d, s.owner+"\n"+s.profile) {
			out[c.ID] = c
		}
	}
	return out
}

// Sync is incremental. Failed embedding/upsert never triggers stale-point cleanup.
func (s *Service) Sync(ctx context.Context) (stats SyncStatus, err error) {
	if !s.syncMu.TryLock() {
		return stats, ErrBusy
	}
	defer s.syncMu.Unlock()
	s.statusMu.Lock()
	s.status.Running = true
	s.statusMu.Unlock()
	defer func() {
		s.statusMu.Lock()
		defer s.statusMu.Unlock()
		if err != nil {
			s.status.Running = false
			s.status.LastError = err.Error()
		} else {
			now := time.Now().UTC()
			stats.LastSuccess = &now
			s.status = stats
		}
	}()
	if err = s.client.collection(ctx, true); err != nil {
		return
	}
	var existing map[string]bool
	existing, err = s.existing(ctx)
	if err != nil {
		return
	}
	current := s.snapshot()
	if len(current) > 50000 {
		return stats, errors.New("색인 청크 50000개 한도를 초과했습니다")
	}
	docs := map[string]bool{}
	pending := []chunk{}
	for id, c := range current {
		docs[c.Document.ID] = true
		if !existing[id] {
			pending = append(pending, c)
		}
	}
	stats.Documents = len(docs)
	stats.Chunks = len(current)
	sort.Slice(pending, func(i, j int) bool { return pending[i].ID < pending[j].ID })
	// Keep provenance points separate while reusing identical redacted text within
	// this fixed-profile sync. The bounded cache never crosses jobs or namespaces.
	vectorsByText := map[string][]float64{}
	for start := 0; start < len(pending); start += 16 {
		end := start + 16
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[start:end]
		texts := []string{}
		missing := map[string]bool{}
		for _, c := range batch {
			if _, cached := vectorsByText[c.Text]; !cached && !missing[c.Text] {
				texts = append(texts, c.Text)
				missing[c.Text] = true
			}
		}
		if len(texts) > 0 {
			var computed [][]float64
			computed, err = s.client.embed(ctx, texts, false)
			if err != nil {
				return
			}
			for i, text := range texts {
				vectorsByText[text] = computed[i]
			}
		}
		points := []any{}
		for _, c := range batch {
			points = append(points, map[string]any{"id": c.ID, "vector": vectorsByText[c.Text], "payload": map[string]any{"owner": s.owner, "profile": s.profile, "knowledge_id": c.Document.ID, "host": c.Document.Host, "unit": c.Document.Unit}})
		}
		err = s.client.q(ctx, "PUT", "/points?wait=true", map[string]any{"points": points}, nil)
		if err != nil {
			return
		}
		stats.Embedded += len(points)
		stats.EmbeddingInputs += len(texts)
		stats.ReusedEmbeddings += len(points) - len(texts)
		if len(vectorsByText) > 512 {
			vectorsByText = map[string][]float64{}
		}
	}
	stale := []string{}
	for id := range existing {
		if _, ok := current[id]; !ok {
			stale = append(stale, id)
		}
	}
	for start := 0; start < len(stale); start += 256 {
		end := start + 256
		if end > len(stale) {
			end = len(stale)
		}
		err = s.client.q(ctx, "POST", "/points/delete?wait=true", map[string]any{"points": stale[start:end]}, nil)
		if err != nil {
			return
		}
		stats.Deleted += end - start
	}
	return
}

type Query struct {
	Query    string   `json:"query"`
	Limit    int      `json:"limit,omitempty"`
	Host     string   `json:"host,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	MinScore *float64 `json:"min_score,omitempty"`
}

func (q *Query) Validate() error {
	q.Query = strings.TrimSpace(q.Query)
	if q.Query == "" || len([]rune(q.Query)) > 2000 {
		return errors.New("검색어는 1..2000자로 입력하세요")
	}
	if q.Limit == 0 {
		q.Limit = 5
	}
	if q.Limit < 1 || q.Limit > 20 {
		return errors.New("검색 개수는 1..20입니다")
	}
	if len(q.Host) > 255 || len(q.Unit) > 255 {
		return errors.New("필터 값이 너무 깁니다")
	}
	if q.MinScore != nil && (math.IsNaN(*q.MinScore) || *q.MinScore < -1 || *q.MinScore > 1) {
		return errors.New("최소 유사도는 -1..1입니다")
	}
	return nil
}

type Hit struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	Version    int       `json:"version"`
	Title      string    `json:"title"`
	Host       string    `json:"host"`
	Unit       string    `json:"unit"`
	Excerpt    string    `json:"excerpt"`
	Score      float64   `json:"score"`
	VerifiedAt time.Time `json:"verified_at"`
	SourceURL  string    `json:"source_url"`
}
type Results struct {
	APIVersion     string `json:"api_version"`
	Mode           string `json:"mode"`
	Hits           []Hit  `json:"hits"`
	CandidateLimit int    `json:"candidate_limit"`
	Caution        string `json:"caution"`
}

func (s *Service) Search(ctx context.Context, q Query) (Results, error) {
	out := Results{APIVersion: "v1", Mode: "vector", Hits: []Hit{}, Caution: "검증된 과거 해결 사례입니다. 현재 환경 적합성과 실행 승인은 별도로 확인하세요."}
	select {
	case s.searchSlots <- struct{}{}:
		defer func() { <-s.searchSlots }()
	default:
		return out, errors.New("검색 요청이 많습니다. 잠시 후 다시 시도하세요")
	}
	if e := q.Validate(); e != nil {
		return out, e
	}
	if e := s.client.collection(ctx, false); e != nil {
		return out, e
	}
	vectors, e := s.client.embed(ctx, []string{Redact(q.Query)}, true)
	if e != nil {
		return out, e
	}
	must := []any{match("owner", s.owner), match("profile", s.profile)}
	if q.Host != "" {
		must = append(must, match("host", q.Host))
	}
	if q.Unit != "" {
		must = append(must, match("unit", q.Unit))
	}
	limit := q.Limit * 8
	out.CandidateLimit = limit
	body := map[string]any{"query": vectors[0], "limit": limit, "filter": map[string]any{"must": must}, "with_payload": true, "with_vector": false}
	if q.MinScore != nil {
		body["score_threshold"] = *q.MinScore
	}
	var response struct {
		Result struct {
			Points []struct {
				point
				Score float64 `json:"score"`
			} `json:"points"`
		} `json:"result"`
	}
	if e = s.client.q(ctx, "POST", "/points/query", body, &response); e != nil {
		return out, e
	}
	// Always revalidate against the authoritative KB, even between syncs or restarts.
	current := s.snapshot()
	seen := map[string]bool{}
	for _, p := range response.Result.Points {
		c, ok := current[p.ID]
		if !ok || p.Payload.Owner != s.owner || p.Payload.Profile != s.profile || seen[c.Document.ID] {
			continue
		}
		d := c.Document
		if q.Host != "" && d.Host != q.Host || q.Unit != "" && d.Unit != q.Unit {
			continue
		}
		if math.IsNaN(p.Score) || math.IsInf(p.Score, 0) {
			continue
		}
		seen[d.ID] = true
		out.Hits = append(out.Hits, Hit{ID: d.ID, IncidentID: d.IncidentID, Version: d.Version, Title: d.Title, Host: d.Host, Unit: d.Unit, Excerpt: c.Text, Score: p.Score, VerifiedAt: d.VerifiedAt, SourceURL: d.SourceURL})
		if len(out.Hits) >= q.Limit {
			break
		}
	}
	return out, nil
}
