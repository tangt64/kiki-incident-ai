package knowledge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var ErrUnavailable = errors.New("지식 검색 저장소 또는 임베딩 서버를 사용할 수 없습니다")
var ErrBusy = errors.New("지식 색인이 이미 진행 중입니다")

type Config struct {
	QdrantURL      string
	QdrantKey      string
	Collection     string
	EmbeddingURL   string
	EmbeddingKey   string
	Model          string
	Revision       string
	Dimensions     int
	QueryPrefix    string
	DocumentPrefix string
	Namespace      string
}

func (c Config) Validate() error {
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}$`).MatchString(c.Namespace) {
		return errors.New("잘못된 지식 저장소 이름")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}$`).MatchString(c.Collection) {
		return errors.New("잘못된 지식 컬렉션 이름")
	}
	if c.Dimensions < 1 || c.Dimensions > 8192 || strings.TrimSpace(c.Model) == "" {
		return errors.New("임베딩 모델과 1..8192 차원을 설정하세요")
	}
	for _, raw := range []string{c.QdrantURL, c.EmbeddingURL} {
		u, e := url.Parse(raw)
		if e != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("올바른 HTTP(S) 지식 서비스 주소를 설정하세요")
		}
	}
	return nil
}

type httpClient struct {
	config Config
	http   *http.Client
}
type upstreamError struct{ code int }

func (e upstreamError) Error() string { return ErrUnavailable.Error() }
func (c *httpClient) request(ctx context.Context, method, endpoint, key, authHeader string, body, out any) error {
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		reader = bytes.NewReader(b)
	}
	r, e := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if e != nil {
		return ErrUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		if authHeader == "api-key" {
			r.Header.Set("api-key", key)
		} else {
			r.Header.Set("Authorization", "Bearer "+key)
		}
	}
	response, e := c.http.Do(r)
	if e != nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return upstreamError{response.StatusCode}
	}
	if out != nil {
		data, e := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
		if e != nil || len(data) > 8<<20 {
			return ErrUnavailable
		}
		if json.Unmarshal(data, out) != nil {
			return ErrUnavailable
		}
	}
	return nil
}
func (c *httpClient) q(ctx context.Context, method, path string, body, out any) error {
	return c.request(ctx, method, strings.TrimRight(c.config.QdrantURL, "/")+"/collections/"+c.config.Collection+path, c.config.QdrantKey, "api-key", body, out)
}
func (c *httpClient) collection(ctx context.Context, create bool) error {
	var response struct {
		Result struct {
			Config struct {
				Params struct {
					Vectors struct {
						Size     int    `json:"size"`
						Distance string `json:"distance"`
					} `json:"vectors"`
				} `json:"params"`
			} `json:"config"`
		} `json:"result"`
	}
	e := c.q(ctx, "GET", "", nil, &response)
	var upstream upstreamError
	if errors.As(e, &upstream) && upstream.code == 404 && create {
		e = c.q(ctx, "PUT", "", map[string]any{"vectors": map[string]any{"size": c.config.Dimensions, "distance": "Cosine"}}, nil)
		var conflict upstreamError
		if e != nil && !(errors.As(e, &conflict) && conflict.code == 409) {
			return e
		}
		return c.collection(ctx, false)
	}
	if e != nil {
		return e
	}
	if response.Result.Config.Params.Vectors.Size != c.config.Dimensions || response.Result.Config.Params.Vectors.Distance != "Cosine" {
		return errors.New("컬렉션 차원 또는 거리 방식 불일치: 새 컬렉션을 설정하세요")
	}
	return nil
}
func (c *httpClient) embed(ctx context.Context, texts []string, query bool) ([][]float64, error) {
	input := make([]string, len(texts))
	prefix := c.config.DocumentPrefix
	if query {
		prefix = c.config.QueryPrefix
	}
	for i, s := range texts {
		input[i] = prefix + s
	}
	var response struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
	}
	if e := c.request(ctx, "POST", c.config.EmbeddingURL, c.config.EmbeddingKey, "Authorization", map[string]any{"model": c.config.Model, "input": input, "encoding_format": "float"}, &response); e != nil {
		return nil, e
	}
	if len(response.Data) != len(input) {
		return nil, ErrUnavailable
	}
	out := make([][]float64, len(input))
	for _, d := range response.Data {
		if d.Index < 0 || d.Index >= len(out) || out[d.Index] != nil || len(d.Embedding) != c.config.Dimensions {
			return nil, ErrUnavailable
		}
		norm := 0.0
		for _, v := range d.Embedding {
			if math.IsInf(v, 0) || math.IsNaN(v) {
				return nil, ErrUnavailable
			}
			norm += v * v
		}
		if norm == 0 || math.IsInf(norm, 0) {
			return nil, ErrUnavailable
		}
		out[d.Index] = d.Embedding
	}
	return out, nil
}
func newClient(config Config) *httpClient {
	return &httpClient{config: config, http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
}
