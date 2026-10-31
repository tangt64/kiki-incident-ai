package agent

import (
	"context"
	"errors"
	"strings"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/core"
)

func (m *Manager) analyzer() Analyzer {
	if m.AnalyzerSnapshot != nil {
		return m.AnalyzerSnapshot()
	}
	model := m.Model
	if m.ModelName != nil {
		model = m.ModelName()
	}
	return Analyzer{Model: model, Version: model, Analyze: m.Analyze}
}

func (m *Manager) enqueueAnalysis(v core.NodeInspection) {
	if m.AnalysisQueue == nil || len(v.Evidence) == 0 {
		return
	}
	if m.AnalyzeConfigured != nil && !m.AnalyzeConfigured() {
		return
	}
	analyzer := m.analyzer()
	if analyzer.Analyze == nil {
		return
	}
	m.mu.Lock()
	if m.lastAI == nil {
		m.lastAI = map[string]time.Time{}
		m.lastStatus = map[string]string{}
	}
	last, status := m.lastAI[v.Host], m.lastStatus[v.Host]
	previous, hasPrevious := m.Store.LatestAnalysis("node:" + v.Host)
	pending := hasPrevious && (previous.State == "queued" || previous.State == "running")
	due := pending || last.IsZero() || time.Since(last) >= m.aiInterval() || status != v.Status || v.Trigger == "manual" || hasPrevious && previous.ConfigVersion != analyzer.Version
	if !due {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	job := core.AnalysisJob{Key: "node:" + v.Host, Kind: "node", Host: v.Host, ObservationID: v.ID, InputVersion: v.ID + ":" + analyzer.Version, ConfigVersion: analyzer.Version, Model: analyzer.Model}
	_, err := m.AnalysisQueue.Submit(analysis.Task{Job: job, Timeout: 120 * time.Second,
		Current: func() bool { return m.analyzer().Version == analyzer.Version },
		Run: func(ctx context.Context) (core.AnalysisResult, error) {
			text, err := analyzer.Analyze(ctx, core.Incident{Host: v.Host, Status: v.Status, Evidence: v.Evidence})
			if err == nil && strings.TrimSpace(text) == "" {
				err = errors.New("model returned an empty analysis")
			}
			return core.AnalysisResult{Text: text}, err
		}})
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.lastAIError = err.Error()
		return
	}
	m.lastAI[v.Host], m.lastStatus[v.Host] = time.Now().UTC(), v.Status
	m.lastAIError = ""
}
