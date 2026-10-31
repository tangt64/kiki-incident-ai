package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NodeMetrics는 Prometheus에서 읽은 node_exporter의 최근 샘플이다.
type NodeMetrics struct {
	Instance      string   `json:"instance"`
	Up            *float64 `json:"up,omitempty"`
	CPUPercent    *float64 `json:"cpu_percent,omitempty"`
	MemoryPercent *float64 `json:"memory_percent,omitempty"`
	DiskPercent   *float64 `json:"disk_percent,omitempty"`
}

type Prometheus struct {
	Endpoint    string
	Job         string
	BearerToken string
	HTTP        *http.Client
}

func (p Prometheus) Snapshot(ctx context.Context) ([]NodeMetrics, error) {
	u, err := url.Parse(p.Endpoint)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("Prometheus URL must be an HTTP(S) origin")
	}
	if u.Scheme == "http" && !promLoopback(u.Hostname()) {
		return nil, errors.New("remote Prometheus requires HTTPS")
	}
	job := p.Job
	if job == "" {
		job = "node"
	}
	if len(job) > 100 || strings.ContainsAny(job, "\r\n") {
		return nil, errors.New("invalid Prometheus job")
	}
	selector := "{job=" + strconv.Quote(job) + "}"
	queries := []struct{ name, expr string }{
		{"up", "up" + selector},
		{"cpu", "100 * (1 - avg by(instance)(rate(node_cpu_seconds_total{job=" + strconv.Quote(job) + ",mode=\"idle\"}[5m])))"},
		{"memory", "100 * (1 - node_memory_MemAvailable_bytes" + selector + " / node_memory_MemTotal_bytes" + selector + ")"},
		{"disk", "100 * (1 - sum by(instance)(node_filesystem_avail_bytes{job=" + strconv.Quote(job) + ",fstype!~\"tmpfs|overlay|squashfs\"}) / sum by(instance)(node_filesystem_size_bytes{job=" + strconv.Quote(job) + ",fstype!~\"tmpfs|overlay|squashfs\"}))"},
	}
	client := p.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	byInstance := map[string]*NodeMetrics{}
	for _, q := range queries {
		endpoint := *u
		endpoint.Path = "/api/v1/query"
		values := url.Values{"query": {q.expr}}
		endpoint.RawQuery = values.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, err
		}
		if p.BearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+p.BearerToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("Prometheus %s: %w", q.name, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("Prometheus %s returned HTTP %d", q.name, resp.StatusCode)
		}
		var result struct {
			Status string `json:"status"`
			Data   struct {
				ResultType string `json:"resultType"`
				Result     []struct {
					Metric map[string]string `json:"metric"`
					Value  []json.RawMessage `json:"value"`
				} `json:"result"`
			} `json:"data"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&result)
		resp.Body.Close()
		if err != nil || result.Status != "success" || result.Data.ResultType != "vector" {
			return nil, fmt.Errorf("invalid Prometheus %s vector", q.name)
		}
		for _, sample := range result.Data.Result {
			instance := sample.Metric["instance"]
			if instance == "" || len(sample.Value) != 2 {
				continue
			}
			var raw string
			if json.Unmarshal(sample.Value[1], &raw) != nil {
				continue
			}
			value, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
				continue
			}
			n := byInstance[instance]
			if n == nil {
				n = &NodeMetrics{Instance: instance}
				byInstance[instance] = n
			}
			v := value
			switch q.name {
			case "up":
				n.Up = &v
			case "cpu":
				n.CPUPercent = &v
			case "memory":
				n.MemoryPercent = &v
			case "disk":
				n.DiskPercent = &v
			}
		}
	}
	out := make([]NodeMetrics, 0, len(byInstance))
	for _, n := range byInstance {
		out = append(out, *n)
	}
	return out, nil
}

func promLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
