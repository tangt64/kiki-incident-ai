package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kiki-incident-ai/internal/agent"
)

type localModelHealth struct {
	Connection  string     `json:"connection"`
	Inference   string     `json:"inference"`
	Queue       string     `json:"queue"`
	Model       string     `json:"model,omitempty"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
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
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.value == config {
		s.health = localModelHealth{Connection: state, CheckedAt: &now, Model: config.Model}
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
