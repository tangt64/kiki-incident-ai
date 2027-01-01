package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"kiki-incident-ai/internal/agent"
)

// Agent inference attempts since process start. Health probes, user chat,
// RAG embeddings and retries inside the model server are not model attempts here.
type agentInferenceAttempts struct {
	Node       uint64 `json:"node"`
	Discussion uint64 `json:"discussion"`
	Universal  uint64 `json:"universal"`
}

func (s *llmSettings) countAttempt(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case "node":
		s.attempts.Node++
	case "discussion":
		s.attempts.Discussion++
	case "universal":
		s.attempts.Universal++
	}
}

type gpuSample struct {
	Percent int       `json:"percent"`
	Used    int       `json:"used_mib"`
	Total   int       `json:"total_mib"`
	Watts   float64   `json:"watts"`
	At      time.Time `json:"at"`
}

func readGPU(ctx context.Context) *gpuSample {
	if os.Getenv("INCIDENT_GPU_MONITOR") != "1" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:18186/gpu", nil)
	if err != nil {
		return nil
	}
	c := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		return nil
	}
	defer r.Body.Close()
	var v gpuSample
	if r.StatusCode != 200 || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&v) != nil || v.Total <= 0 || v.Used < 0 || v.Used > v.Total || v.Percent < 0 || v.Percent > 100 || v.Watts < 0 {
		return nil
	}
	v.At = time.Now().UTC()
	return &v
}

type localModelHealth struct {
	MeanGPU       int                    `json:"gpu_mean"`
	MeanResponse  int64                  `json:"mean_response_ms"`
	Waiting       int                    `json:"waiting"`
	Active        int                    `json:"active"`
	Limit         int                    `json:"limit"`
	WaitTimeouts  int64                  `json:"wait_timeouts"`
	ModelTimeouts int64                  `json:"model_timeouts"`
	GPU           *gpuSample             `json:"gpu,omitempty"`
	Attempts      agentInferenceAttempts `json:"agent_attempts"`
	Connection    string                 `json:"connection"`
	Inference     string                 `json:"inference"`
	Queue         string                 `json:"queue"`
	Model         string                 `json:"model,omitempty"`
	CheckedAt     *time.Time             `json:"checked_at,omitempty"`
	LastSuccess   *time.Time             `json:"last_success,omitempty"`
}

type agentModelStatus struct {
	agent.Status
	ModelHealth localModelHealth `json:"model_health"`
}

func (s *llmSettings) probe(ctx context.Context) {
	config := s.get()
	if config.URL == "" {
		return
	}
	state := "misconfigured"
	if validLLMConfig(config) == nil {
		state = probeModelEndpoint(ctx, config.URL, s.key())
	}
	gpu := readGPU(ctx)
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.value == config {
		if gpu != nil && gpu.At.After(s.budget.sampled) {
			if gpu.At.Sub(s.budget.sampled) > 45*time.Second {
				s.budget.smooth = float64(gpu.Percent)
			} else {
				s.budget.smooth = .6*s.budget.smooth + .4*float64(gpu.Percent)
			}
			s.budget.sampled = gpu.At
		}
		s.health = localModelHealth{GPU: gpu, Connection: state, CheckedAt: &now, Model: config.Model}
	}
}

func probeModelEndpoint(ctx context.Context, endpoint, key string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "misconfigured"
	}
	u.Path, u.RawPath = "/health", ""
	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "misconfigured"
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var operation *net.OpError
		if errors.As(err, &operation) && operation.Op == "dial" {
			return "unreachable"
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return "probe_timeout"
		}
		return "connection_error"
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return "ready"
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return "probe_unsupported"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "probe_forbidden"
	case http.StatusServiceUnavailable:
		buf, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		var body struct {
			Status string
			Error  struct{ Message, Type string }
		}
		if json.Unmarshal(buf, &body) == nil && strings.Contains(strings.ToLower(body.Status+" "+body.Error.Message+" "+body.Error.Type), "loading") {
			return "starting"
		}
	}
	return "unavailable"
}

func (s *llmSettings) monitorHealth(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		s.probe(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *llmSettings) recordInference(config llmConfig, err error) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.value != config {
		return
	}
	s.lastRequest = llmTestStatus{State: "success", CheckedAt: now}
	if err == nil {
		s.lastSuccess = now
	} else {
		s.lastRequest.State = "failed"
		s.lastRequest.Error = err.Error()
	}
}

func (s *llmSettings) modelHealth(status agent.Status) localModelHealth {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := s.health
	b := &s.budget
	result.MeanGPU = int(b.smooth + .5)
	result.MeanResponse = b.elapsedMS / max(1, b.completed)
	result.Waiting = b.waiting
	result.Active = len(b.slots)
	result.Limit = b.limit(result.GPU)
	result.WaitTimeouts = b.waitFailures
	result.ModelTimeouts = b.modelFailures
	result.Attempts = s.attempts
	result.Model = s.value.Model
	if s.value.URL == "" {
		result.Connection = "disabled"
	} else if result.Connection == "" {
		result.Connection = "checking"
	}
	result.Queue = "idle"
	q := status.AnalysisQueue
	switch {
	case q.Capacity > 0 && q.Queued >= q.Capacity:
		result.Queue = "saturated"
	case q.Running > 0 || q.Queued > 0:
		result.Queue = "active"
	}
	// A success on a previous endpoint or model is never presented as a success
	// for a newly saved setting. Status returned by older server callers is kept.
	if status.LastAISuccess != nil && status.LastAISuccess.After(s.changedAt) {
		result.LastSuccess = status.LastAISuccess
	}
	if s.lastSuccess.After(s.changedAt) && (result.LastSuccess == nil || s.lastSuccess.After(*result.LastSuccess)) {
		last := s.lastSuccess
		result.LastSuccess = &last
	}
	errText := ""
	if status.AIOutcomeAt.After(s.changedAt) && (result.LastSuccess == nil || !status.AIOutcomeAt.Before(*result.LastSuccess)) {
		errText = strings.ToLower(status.LastAIError)
	}
	if s.lastRequest.CheckedAt.After(s.changedAt) && s.lastRequest.CheckedAt.After(status.AIOutcomeAt) {
		errText = strings.ToLower(s.lastRequest.Error)
	}
	switch {
	case q.Running > 0 && !status.OldestAIStartedAt.IsZero() && time.Since(status.OldestAIStartedAt) > 15*time.Second:
		result.Inference = "slow"
	case strings.Contains(errText, "deadline exceeded"), strings.Contains(errText, "timeout"), strings.Contains(errText, "timed out"):
		result.Inference = "slow"
	case errText != "":
		result.Inference = "failed"
	case result.LastSuccess != nil:
		result.Inference = "responding"
	default:
		result.Inference = "untested"
	}
	return result
}
