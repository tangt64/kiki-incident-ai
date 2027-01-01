package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
)

var ErrBusy = errors.New("node inspection already running")
var failedServiceUnit = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)

type AnalyzeFunc func(context.Context, core.Incident) (string, error)

// Captured once per request, so a model/settings change cannot relabel old output.
type Analyzer struct {
	Model   string
	Version string
	Analyze AnalyzeFunc
	Admit   func(context.Context, bool) (context.Context, func(), error)
}

type NodeObservation struct {
	ServiceState string `json:"service_state,omitempty"`
	Metrics      map[string]float64
	Evidence     []core.Evidence
	SystemdKnown bool
	Errors       []string
}

type Manager struct {
	AnalysisQueue     *analysis.Queue
	AnalyzerSnapshot  func() Analyzer
	Store             *core.Store
	Prometheus        collector.Prometheus
	Analyze           AnalyzeFunc
	AnalyzeConfigured func() bool
	ModelName         func() string
	Model             string
	Interval          time.Duration
	AIInterval        time.Duration
	AfterRun          func(context.Context, string, []core.NodeInspection)
	ObserveNode       func(context.Context, core.NodeStatus) NodeObservation

	mu                sync.Mutex
	running           bool
	lastRun           time.Time
	lastError         string
	lastCount         int
	lastAIError       string
	roundOffset       int
	fleetCount        int
	lastRoundDuration time.Duration
}

type Status struct {
	NodeOutcomes               map[string]int  `json:"node_outcomes,omitempty"`
	InspectionFreshnessSeconds int             `json:"inspection_freshness_seconds"`
	AnalysisQueue              analysis.Status `json:"analysis_queue"`
	FleetCount                 int             `json:"fleet_count"`
	BatchLimit                 int             `json:"batch_limit"`
	Running                    bool            `json:"running"`
	LastRun                    time.Time       `json:"last_run,omitempty"`
	LastError                  string          `json:"last_error,omitempty"`
	LastCount                  int             `json:"last_count"`
	IntervalSeconds            int             `json:"interval_seconds"`
	AIIntervalSeconds          int             `json:"ai_interval_seconds"`
	AIConfigured               bool            `json:"ai_configured"`
	PrometheusConfigured       bool            `json:"prometheus_configured"`
	SSHObservationConfigured   bool            `json:"ssh_observation_configured"`
	LastAISuccess              *time.Time      `json:"last_ai_success,omitempty"`
	LastAIError                string          `json:"last_ai_error,omitempty"`
	AIOutcomeAt                time.Time       `json:"ai_outcome_at,omitempty"`
	AIConfigVersion            string          `json:"-"`
	OldestAIStartedAt          time.Time       `json:"-"`
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	configured := m.Analyze != nil || m.AnalyzerSnapshot != nil
	if m.AnalyzeConfigured != nil {
		configured = m.AnalyzeConfigured()
	}
	status := Status{Running: m.running, LastRun: m.lastRun, LastError: m.lastError, LastCount: m.lastCount, IntervalSeconds: int(m.interval().Seconds()), AIIntervalSeconds: int(m.aiInterval().Seconds()), AIConfigured: configured, PrometheusConfigured: m.Prometheus.Endpoint != "", SSHObservationConfigured: m.ObserveNode != nil, LastAIError: m.lastAIError}
	if m.AnalysisQueue != nil {
		status.AnalysisQueue = m.AnalysisQueue.Status()
		status.AIConfigVersion = m.analyzer().Version
		status.NodeOutcomes = map[string]int{}
		for _, job := range m.Store.AnalysisStats() {
			if job.State == "running" && !job.StartedAt.IsZero() && (status.OldestAIStartedAt.IsZero() || job.StartedAt.Before(status.OldestAIStartedAt)) {
				status.OldestAIStartedAt = job.StartedAt
			}
			if job.Kind != "node" || job.ConfigVersion != "" && job.ConfigVersion != status.AIConfigVersion {
				continue
			}
			status.NodeOutcomes[job.State]++
			if job.State == "succeeded" && !job.FinishedAt.IsZero() &&
				(status.LastAISuccess == nil || job.FinishedAt.After(*status.LastAISuccess)) {
				at := job.FinishedAt
				status.LastAISuccess = &at
			}
			if (job.State == "succeeded" || job.State == "failed") && job.FinishedAt.After(status.AIOutcomeAt) {
				status.AIOutcomeAt = job.FinishedAt
				if job.State == "failed" {
					status.LastAIError = job.Error
				} else {
					status.LastAIError = ""
				}
			}
		}
	}
	status.InspectionFreshnessSeconds = int(m.inspectionFreshnessLocked().Seconds())
	status.FleetCount = m.fleetCount
	status.BatchLimit = 25
	return status
}

func (m *Manager) interval() time.Duration {
	if m.Interval > 0 {
		return m.Interval
	}
	return time.Minute
}
func (m *Manager) aiInterval() time.Duration {
	if m.AIInterval > 0 {
		return m.AIInterval
	}
	return 5 * time.Minute
}

func (m *Manager) Start(ctx context.Context) {
	go func() {
		_ = m.RunOnce(ctx, "scheduled")
		ticker := time.NewTicker(m.interval())
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = m.RunOnce(ctx, "scheduled")
			}
		}
	}()
}

func (m *Manager) RunOnce(ctx context.Context, trigger string) error {
	started := time.Now()
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return ErrBusy
	}
	m.running = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.lastRoundDuration = time.Since(started)
		fresh := m.inspectionFreshnessLocked()
		m.running = false
		m.mu.Unlock()
		m.Store.SetObservationFreshness(fresh)
	}()
	nodes := m.Store.Nodes()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Host < nodes[j].Host })
	m.mu.Lock()
	m.fleetCount = len(nodes)
	fresh := m.inspectionFreshnessLocked()
	if len(nodes) > 25 {
		offset := m.roundOffset % len(nodes)
		batch := make([]core.NodeStatus, 0, 25)
		for i := 0; i < 25; i++ {
			batch = append(batch, nodes[(offset+i)%len(nodes)])
		}
		m.roundOffset = (offset + 25) % len(nodes)
		nodes = batch
	}
	m.mu.Unlock()
	m.Store.SetObservationFreshness(fresh)
	metrics := []collector.NodeMetrics{}
	var metricErr error
	if m.Prometheus.Endpoint != "" {
		metricCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		metrics, metricErr = m.Prometheus.Snapshot(metricCtx)
		cancel()
	}
	var firstErr error
	count := 0
	roundInspections := make([]core.NodeInspection, 0, len(nodes))
	for _, node := range nodes {
		if ctx.Err() != nil {
			firstErr = ctx.Err()
			break
		}
		var metric *collector.NodeMetrics
		for i := range metrics {
			if Matches(node, metrics[i]) {
				metric = &metrics[i]
				break
			}
		}
		inspection := m.inspect(ctx, node, metric, metricErr, trigger)
		saved, err := m.Store.SaveInspection(inspection)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		inspection = saved
		m.enqueueAnalysis(inspection)
		roundInspections = append(roundInspections, inspection)
		for _, evidence := range inspection.Evidence {
			if !inspection.SystemdKnown || evidence.Source != "systemd" {
				continue
			}
			for _, unit := range strings.Fields(evidence.Message) {
				if !failedServiceUnit.MatchString(unit) {
					continue
				}
				if _, err := m.Store.RecordServiceFailure(node.Host, unit, evidence, inspection.Metrics); err != nil && firstErr == nil {
					firstErr = err
				}
				break
			}
		}
		if severity, alerts := monitoringAlert(inspection); severity != "" {
			if _, err := m.Store.RecordMonitoringAlert(node.Host, severity, alerts); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := m.Store.ReconcileMonitoringRecovery(node.Host); err != nil && firstErr == nil {
			firstErr = err
		}
		count++
	}
	m.mu.Lock()
	m.lastRun = time.Now().UTC()
	m.lastCount = count
	if firstErr != nil {
		m.lastError = firstErr.Error()
	} else if metricErr != nil {
		m.lastError = metricErr.Error()
	} else {
		m.lastError = ""
	}
	m.mu.Unlock()
	if _, err := m.Store.Correlate(); err != nil && firstErr == nil {
		firstErr = err
	}
	if m.AfterRun != nil {
		m.AfterRun(ctx, trigger, roundInspections)
	}
	if err := m.Store.ApplyEventRetention(); err != nil && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		m.mu.Lock()
		m.lastError = firstErr.Error()
		m.mu.Unlock()
	}
	return firstErr
}

func (m *Manager) InspectNode(ctx context.Context, host string) (core.NodeInspection, error) {
	var node *core.NodeStatus
	for _, candidate := range m.Store.Nodes() {
		if candidate.Host == host {
			copy := candidate
			node = &copy
			break
		}
	}
	if node == nil {
		return core.NodeInspection{}, errors.New("node not found")
	}
	var metric *collector.NodeMetrics
	var metricErr error
	if m.Prometheus.Endpoint != "" {
		metricCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		metrics, err := m.Prometheus.Snapshot(metricCtx)
		cancel()
		metricErr = err
		for i := range metrics {
			if Matches(*node, metrics[i]) {
				metric = &metrics[i]
				break
			}
		}
	}
	saved, err := m.Store.SaveInspection(m.inspect(ctx, *node, metric, metricErr, "manual"))
	if err == nil {
		m.enqueueAnalysis(saved)
	}
	return saved, err
}

func (m *Manager) inspect(ctx context.Context, node core.NodeStatus, metric *collector.NodeMetrics, metricErr error, trigger string) core.NodeInspection {
	now := time.Now().UTC()
	evidence := m.Store.RecentNodeEvidence(node.Host, 12)
	evidence = append(evidence, localSystemdEvidence(ctx, node.Host, now)...)
	values := map[string]float64{}
	localValues, localEvidence := localProcEvidence(node.Host, now)
	for key, value := range localValues {
		values[key] = value
	}
	evidence = append(evidence, localEvidence...)
	if metric != nil {
		for _, item := range []struct {
			name string
			ptr  *float64
		}{{"up", metric.Up}, {"cpu_percent", metric.CPUPercent}, {"memory_percent", metric.MemoryPercent}, {"disk_percent", metric.DiskPercent}} {
			if item.ptr != nil {
				values[item.name] = *item.ptr
				evidence = append(evidence, core.Evidence{Time: now, Source: "prometheus", Message: fmt.Sprintf("%s: %.1f", item.name, *item.ptr)})
			}
		}
	}
	observation := NodeObservation{}
	if m.ObserveNode != nil && node.Registered && node.Address != "" {
		observation = m.ObserveNode(ctx, node)
		for key, value := range observation.Metrics {
			values[key] = value
		}
		evidence = append(evidence, observation.Evidence...)
	}
	status := "unknown"
	if len(values) > 0 || observation.SystemdKnown {
		status = "normal"
	}
	otherIncident := false
	for _, incident := range m.Store.List() {
		if incident.Host == node.Host && incident.Status != "resolved" && incident.Key != node.Host+"|monitoring" {
			otherIncident = true
			break
		}
	}
	for _, item := range evidence {
		if item.Source == "systemd" && now.Sub(item.Time) < 3*time.Minute {
			status = "critical"
		}
	}
	if up, ok := values["up"]; ok && up == 0 {
		status = "critical"
	}
	for _, key := range []string{"cpu_percent", "memory_percent", "disk_percent"} {
		if values[key] >= 90 && status != "critical" {
			status = "warning"
		}
	}
	if observation.ServiceState == "critical" {
		status = "critical"
	} else if observation.ServiceState == "normal" && status == "unknown" {
		status = "normal"
	}
	summary := fmt.Sprintf("%s: 근거 %d건, 미해결 Incident %d건", node.Host, len(evidence), node.ActiveIncidents)
	for _, item := range []struct{ key, label string }{{"cpu_percent", "CPU"}, {"memory_percent", "메모리"}, {"disk_percent", "디스크"}} {
		if value, ok := values[item.key]; ok {
			summary += fmt.Sprintf(", %s %.1f%%", item.label, value)
		}
	}
	if load, ok := values["load_1m"]; ok {
		summary += fmt.Sprintf(", 1분 부하 %.2f", load)
	}
	if metricErr != nil {
		summary += ". Prometheus 조회 실패: " + metricErr.Error()
	}
	if len(observation.Errors) > 0 {
		summary += ". 수집 확인: " + strings.Join(observation.Errors, "; ")
	}
	uncertainty := "관측된 근거만으로 장애 원인을 확정할 수 없습니다."
	if status == "unknown" {
		if otherIncident {
			uncertainty = "미해결 Incident는 남아 있으나 현재 서비스·메트릭 상태는 확인되지 않았습니다."
		} else {
			uncertainty = "최근 메트릭·journal 근거가 없어 현재 노드 상태를 확인할 수 없습니다."
		}
	} else {
		uncertainty = "현재 서비스·메트릭 관측 결과입니다. 미해결 Incident의 처리 상태와 별개입니다."
	}
	v := core.NodeInspection{NodeID: node.NodeID, ServiceState: observation.ServiceState, SystemdKnown: observation.SystemdKnown, Host: node.Host, At: now, Status: status, Metrics: values, Evidence: evidence, Summary: summary, Analysis: summary, Trigger: trigger, Uncertainty: uncertainty}
	v.BindAnalysisTarget(node.Address)
	// Observation is persisted before any inference is submitted.
	previous := m.Store.Inspections(node.Host, 1)
	if trigger == "manual" || len(v.Evidence) == 0 || m.AnalysisQueue == nil || m.AnalyzeConfigured != nil && !m.AnalyzeConfigured() {
		return v
	}
	analyzer := m.analyzer()
	if analyzer.Analyze == nil {
		return v
	}
	if len(previous) > 0 && previous[0].AnalysisSignal() == v.AnalysisSignal() && previous[0].AIUsed && previous[0].AnalysisConfigVersion == analyzer.Version && time.Since(previous[0].AIAt) < m.aiInterval() {
		p := previous[0]
		v.Analysis, v.AIUsed, v.AIAt, v.Model = p.Analysis, true, p.AIAt, p.Model
		v.AnalysisObservationID = p.AnalysisObservationID
		v.AnalysisConfigVersion = p.AnalysisConfigVersion
		v.AnalysisState = "reused"
	} else if job, ok := m.Store.LatestAnalysis("node:" + v.Host); ok && job.ConfigVersion == analyzer.Version && job.SignalVersion == v.AnalysisSignal() {
		if job.State == "running" || job.State == "queued" {
			v.AnalysisState = "previous_pending"
		} else if job.State != "interrupted" && job.State != "cancelled" && time.Since(job.QueuedAt) < m.aiInterval() {
			v.AnalysisState = "cooldown"
		}
	}

	return v
}

func monitoringAlert(v core.NodeInspection) (string, []core.Evidence) {
	severity := ""
	if up, ok := v.Metrics["up"]; ok && up == 0 {
		severity = "critical"
	}
	for _, key := range []string{"cpu_percent", "memory_percent", "disk_percent"} {
		if value, ok := v.Metrics[key]; ok && value >= 90 && severity == "" {
			severity = "warning"
		}
	}
	alerts := []core.Evidence{}
	for _, evidence := range v.Evidence {
		if (evidence.Source == "prometheus" || evidence.Source == "procfs" || evidence.Source == "cpu-inspection") && severity != "" {
			alerts = append(alerts, evidence)
		}
	}
	return severity, alerts
}

func localSystemdEvidence(ctx context.Context, host string, now time.Time) []core.Evidence {
	if !isLocalNode(host) {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(checkCtx, "systemctl", "list-units", "--type=service", "--state=failed", "--all", "--no-legend", "--no-pager", "--plain").Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(string(output), "\n")
	result := []core.Evidence{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 300 {
			line = line[:300]
		}
		result = append(result, core.Evidence{Time: now, Source: "systemd", Message: "실패한 유닛: " + line})
		if len(result) >= 10 {
			break
		}
	}
	return result
}

func isLocalNode(host string) bool {
	local, _ := os.Hostname()
	alias := os.Getenv("INCIDENT_LOCAL_NODE_HOST")
	return strings.EqualFold(host, local) || alias != "" && strings.EqualFold(host, alias)
}

func localProcEvidence(host string, now time.Time) (map[string]float64, []core.Evidence) {
	values := map[string]float64{}
	evidence := []core.Evidence{}
	if !isLocalNode(host) {
		return values, evidence
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, available float64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			value, _ := strconv.ParseFloat(fields[1], 64)
			if fields[0] == "MemTotal:" {
				total = value
			}
			if fields[0] == "MemAvailable:" {
				available = value
			}
		}
		if total > 0 {
			pct := 100 * (1 - available/total)
			values["memory_percent"] = pct
			evidence = append(evidence, core.Evidence{Time: now, Source: "procfs", Message: fmt.Sprintf("로컬 메모리 사용률 %.1f%%", pct)})
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if load, err := strconv.ParseFloat(fields[0], 64); err == nil {
				values["load_1m"] = load
				evidence = append(evidence, core.Evidence{Time: now, Source: "procfs", Message: fmt.Sprintf("로컬 1분 부하 %.2f", load)})
			}
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				values["uptime_seconds"] = seconds
				evidence = append(evidence, core.Evidence{Time: now, Source: "procfs", Message: fmt.Sprintf("로컬 가동 시간 %.0f초", seconds)})
			}
		}
	}
	return values, evidence
}

func Matches(node core.NodeStatus, metric collector.NodeMetrics) bool {
	instance := metric.Instance
	if host, _, err := net.SplitHostPort(instance); err == nil {
		instance = host
	}
	return strings.EqualFold(instance, node.Host) || node.Address != "" && strings.EqualFold(instance, node.Address)
}

// Presentation freshness follows fleet rotation and measured round duration.
// Recovery authorization still requires fresh independent checks (three minutes).
func (m *Manager) inspectionFreshnessLocked() time.Duration {
	batches := (m.fleetCount + 24) / 25
	if batches < 1 {
		batches = 1
	}
	window := (m.interval()+m.lastRoundDuration)*time.Duration(batches) + time.Minute
	if window < 3*time.Minute {
		return 3 * time.Minute
	}
	return window
}
