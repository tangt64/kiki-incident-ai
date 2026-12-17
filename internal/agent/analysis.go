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
	if v.AnalysisState == "reused" {
		return
	}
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
	var interval time.Duration
	if v.Trigger != "manual" {
		interval = m.aiInterval()
	}
	job := core.AnalysisJob{SignalVersion: v.AnalysisSignal(), Key: "node:" + v.Host, Kind: "node", Host: v.Host, ObservationID: v.ID, InputVersion: v.ID + ":" + analyzer.Version, ConfigVersion: analyzer.Version, Model: analyzer.Model}
	_, err := m.AnalysisQueue.Submit(analysis.Task{Job: job, MinInterval: interval, Timeout: 120 * time.Second,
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
	m.lastAIError = ""
}
