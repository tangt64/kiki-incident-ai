package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type monitoringStage struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type monitoringConfiguration struct {
	Host      string  `json:"host"`
	Stack     string  `json:"stack"`
	Metric    string  `json:"metric"`
	PromQL    string  `json:"promql"`
	Duration  string  `json:"duration"`
	Threshold float64 `json:"threshold"`
	Installed bool    `json:"installed"`
}

func validMonitoringMetric(metric string) bool {
	switch metric {
	case "cpu_percent", "memory_percent", "disk_percent", "up":
		return true
	}
	return false
}
func monitoringURL(host, metric string) string {
	return "/?" + url.Values{"monitor_host": {host}, "monitor_metric": {metric}}.Encode() + "#observability"
}
func configurationFromBundle(b observabilityBundle) monitoringConfiguration {
	var c monitoringConfiguration
	_ = json.Unmarshal([]byte(b.Files["monitoring.json"]), &c)
	c.Host = b.Host
	c.Stack = b.Stack
	return c
}
func (e *observabilityExecutor) latestMonitoringConfiguration(host string) (monitoringConfiguration, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.runs) - 1; i >= 0; i-- {
		r := e.runs[i]
		if r.Host == host && r.Mode == "execute" && r.Configuration.Metric != "" {
			return r.Configuration, true
		}
	}
	return monitoringConfiguration{}, false
}
func (e *observabilityExecutor) installationRecorded(host string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.runs) - 1; i >= 0; i-- {
		r := e.runs[i]
		if r.Host == host && r.Mode == "execute" {
			if r.ExitCode == 0 {
				return true
			}
			for _, s := range r.Stages {
				if s.Key == "installation" && s.Status == "complete" {
					return true
				}
			}
			return false
		}
	}
	return false
}

func (e *observabilityExecutor) installationStage(host string) monitoringStage {
	stage := monitoringStage{"installation", "설치 완료", "unverified", "설치 실행 기록 없음 · 구성 생성·설치에서 등록하세요"}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.runs) - 1; i >= 0; i-- {
		run := e.runs[i]
		if run.Host != host || run.Mode != "execute" {
			continue
		}
		if run.ExitCode < 0 {
			stage.Status = "waiting"
			stage.Detail = "현재 구성 설치·실행 후 검증 진행 중"
			return stage
		}
		for _, stored := range run.Stages {
			if stored.Key == "installation" {
				return stored
			}
		}
		if run.ExitCode == 0 {
			stage.Status = "complete"
			stage.Detail = "저장된 구성 설치 완료 · 수집·규칙 결과는 별도 표시"
		} else {
			stage.Status = "failed"
			stage.Detail = "이전 설치 실패·중단 · 일부 적용 여부 확인 필요"
		}
		return stage
	}
	return stage
}

func monitoringProgress(c monitoringConfiguration, sources map[string]json.RawMessage, now time.Time) []monitoringStage {
	stages := []monitoringStage{{"installation", "설치 완료", "unverified", "설치 실행 기록을 확인하세요"}, {"collection", "수집 확인", "waiting", "최신 데이터 수집 대기"}, {"rules", "규칙 적용 확인", "waiting", "요청한 알림 규칙 조회 대기"}, {"display", "화면 연결 완료", "waiting", "표시할 실제 시계열 대기"}}
	collection := true
	if c.Stack != "loki" {
		sample, known := sourceNumber(sources["last_sample"])
		_, metricOK := sourceNumber(sources[c.Metric])
		up, upOK := sourceNumber(sources["up"])
		collection = known && now.Unix()-int64(sample) <= 120 && int64(sample) <= now.Unix()+10 && metricOK && upOK && up == 1
		if !collection {
			stages[1].Detail = "node_exporter 최신 지표·연결 확인 대기"
		}
	}
	if c.Stack != "prometheus" {
		var logs struct {
			Error string
			Data  struct{ Result []struct{ Values [][]string } }
		}
		found := false
		if json.Unmarshal(sources["logs"], &logs) == nil && logs.Error == "" {
			for _, s := range logs.Data.Result {
				if len(s.Values) > 0 {
					found = true
				}
			}
		}
		collection = collection && found
		if !found {
			stages[1].Detail = "Loki journal 로그 유입 확인 대기"
		}
	}
	if collection {
		stages[1].Status = "complete"
		stages[1].Detail = "선택한 수집원의 실제 최신 데이터 확인"
	}
	if !collection {
		keys := []string{"logs"}
		if c.Stack == "prometheus" {
			keys = []string{c.Metric, "last_sample", "up"}
		} else if c.Stack == "both" {
			keys = append(keys, c.Metric, "last_sample", "up")
		}
		for _, key := range keys {
			var source struct{ Error string }
			if json.Unmarshal(sources[key], &source) == nil && source.Error != "" {
				stages[1].Status = "failed"
				stages[1].Detail = "실제 수집원 연결·조회 실패 · 서비스/수집 설정 확인 필요"
			}
		}
	}
	if c.Stack == "loki" {
		stages[2].Status = "not_applicable"
		stages[2].Detail = "로그 수집 구성 · Prometheus 알림 규칙 대상 아님"
	} else if c.PromQL == "" {
		stages[2].Status = "unverified"
		stages[2].Detail = "저장된 감시 조건 없음 · 구성을 생성·실행하세요"
	} else {
		var response struct {
			Error string
			Data  struct {
				Groups []struct {
					Rules []struct {
						Name, Query, Health, LastError string
						Duration                       float64
						Labels                         map[string]string
					}
				}
			}
		}
		if json.Unmarshal(sources["rules"], &response) != nil || response.Error != "" {
			stages[2].Status = "failed"
			stages[2].Detail = "Prometheus 규칙 API 조회 실패"
		} else {
			stages[2].Status = "failed"
			stages[2].Detail = "요청한 규칙이 적용되지 않았습니다"
			normalize := func(s string) string { return strings.Join(strings.Fields(s), "") }
			duration, err := time.ParseDuration(c.Duration)
			for _, group := range response.Data.Groups {
				for _, rule := range group.Rules {
					if rule.Name == "KikiNodeThreshold" && rule.Labels["kiki_host"] == c.Host && normalize(rule.Query) == normalize(c.PromQL) && (c.Duration == "" || err == nil && math.Abs(rule.Duration-duration.Seconds()) < 0.01) {
						stages[2].Status = "complete"
						stages[2].Detail = "요청한 임계값·지속 시간의 실제 규칙 적용 확인"
						if rule.Health == "err" || rule.LastError != "" {
							stages[2].Status = "failed"
							stages[2].Detail = "적용된 규칙의 평가 오류"
						}
					}
				}
			}
		}
	}
	if c.Stack == "loki" {
		if collection {
			stages[3].Status = "ready"
			stages[3].Detail = "최근 로그 화면 연결 준비"
		}
	} else if recentMonitoringHistory(sources["history"], now) {
		stages[3].Status = "ready"
		stages[3].Detail = "요청한 지표의 실제 그래프 조회 준비"
	}
	return stages
}

func recentMonitoringHistory(raw json.RawMessage, now time.Time) bool {
	var history struct {
		Data struct {
			Result []struct{ Values [][]json.RawMessage }
		}
	}
	if json.Unmarshal(raw, &history) != nil {
		return false
	}
	for _, series := range history.Data.Result {
		for _, point := range series.Values {
			if len(point) != 2 {
				continue
			}
			var timestamp float64
			var value string
			if json.Unmarshal(point[0], &timestamp) != nil || json.Unmarshal(point[1], &value) != nil {
				continue
			}
			v, err := strconv.ParseFloat(value, 64)
			if err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && float64(now.Unix())-timestamp <= 120 && timestamp <= float64(now.Unix()+10) {
				return true
			}
		}
	}
	return false
}
func monitoringStageText(stages []monitoringStage) string {
	var out strings.Builder
	for _, s := range stages {
		fmt.Fprintf(&out, "%s: %s · %s\n", s.Label, s.Status, s.Detail)
	}
	return out.String()
}
