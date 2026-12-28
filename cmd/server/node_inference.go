package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"net/http"
	"time"
)

func nodeAnalyzer(s *core.Store, llm *llmSettings, activities *agentActivityRegistry) agent.Analyzer {
	config := llm.get()
	client := investigator.Client{CompactNode: true, Endpoint: config.URL, Model: config.Model, APIKey: llm.key(), HTTP: &http.Client{Timeout: 150 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return agent.Analyzer{Model: config.Model, Version: discussionVersion(config), Admit: func(ctx context.Context, low bool) (context.Context, func(), error) {
		gate, stop := context.WithTimeout(ctx, 120*time.Second)
		defer stop()
		_, release, err := llm.acquire(gate, "observer", low)
		if err != nil {
			return ctx, nil, fmt.Errorf("추론 대기 실패: %w", err)
		}
		return investigator.WithUsage(ctx, func(n int) { llm.mu.Lock(); llm.budget.tokens["observer"] += n; llm.mu.Unlock() }), release, nil
	}, Analyze: func(ctx context.Context, incident core.Incident) (string, error) {
		finish := activities.begin("observer", "analysis", "노드 근거의 비동기 Local LLM 진단", activities.targets([]string{incident.Host}))
		related := []core.Incident{}
		for _, item := range s.List() {
			if item.Host == incident.Host && item.Status == "resolved" && core.RAGKnowledgeIndex(item) >= 0 {
				related = append(related, item)
				if len(related) >= 5 {
					break
				}
			}
		}
		llm.countAttempt("node")
		answer, err := client.Diagnose(ctx, incident, related)
		finish(err)
		return answer, err
	}}
}

func (s *llmSettings) interactiveGate(role string) func(context.Context) (context.Context, func(), error) {
	return func(ctx context.Context) (context.Context, func(), error) { return s.acquire(ctx, role, false) }
}
