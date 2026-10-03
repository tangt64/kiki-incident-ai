package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Verification uses fresh SSH reads and the actual Prometheus rule API, never the install exit code alone.
func (e *observabilityExecutor) verifyMonitoring(ctx context.Context, b observabilityBundle, progress ...func([]monitoringStage)) (string, string, error) {
	var intent struct{ Metric, PromQL string }
	if err := json.Unmarshal([]byte(b.Files["monitoring.json"]), &intent); err != nil {
		return "failed", "수집 검증용 manifest 해석 실패", err
	}
	deadline := time.Now().Add(75 * time.Second)
	last := "최초 샘플 대기"
	for {
		sources, err := e.monitoring.readMetric(ctx, b.Host, true, intent.Metric)
		if err != nil {
			return "failed", "실행 후 SSH 수집 조회 실패", err
		}
		stages := monitoringProgress(configurationFromBundle(b), sources, time.Now())
		stages[0].Status = "complete"
		stages[0].Detail = "설치 실행 종료 코드 0 · 수집/규칙 결과는 별도 표시"
		if len(progress) > 0 {
			progress[0](stages)
		}
		state, detail, err := verifyMonitoringSources(b.Stack, b.Host, intent.Metric, intent.PromQL, sources, time.Now())
		if err == nil && stages[2].Status == "failed" {
			err = fmt.Errorf("reviewed rule missing")
			state = "failed"
			detail = stages[2].Detail
		}
		last = detail
		if err != nil {
			return "failed", detail, err
		}
		if state == "ready" {
			return state, detail, nil
		}
		if time.Now().After(deadline) {
			return "waiting", last, nil
		}
		select {
		case <-ctx.Done():
			return "failed", "검증 시간 초과", ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
}

func verifyMonitoringSources(stack, host, metric, expr string, sources map[string]json.RawMessage, now time.Time) (string, string, error) {
	pending := []string{}
	if stack != "loki" {
		var rules struct {
			Error string
			Data  struct {
				Groups []struct {
					Rules []struct {
						Name, Query, Health, LastError string
						Labels                         map[string]string
					}
				}
			}
		}
		if json.Unmarshal(sources["rules"], &rules) != nil || rules.Error != "" {
			return "failed", "Prometheus 규칙 조회 실패", fmt.Errorf("rule API unavailable")
		}
		matched := false
		normalize := func(s string) string { return strings.Join(strings.Fields(s), "") }
		for _, group := range rules.Data.Groups {
			for _, rule := range group.Rules {
				if rule.Name == "KikiNodeThreshold" && rule.Labels["kiki_host"] == host && normalize(rule.Query) == normalize(expr) {
					if rule.LastError != "" || rule.Health == "err" {
						return "failed", "Prometheus 알림 규칙 평가 실패", fmt.Errorf("rule evaluation failed")
					}
					matched = true
				}
			}
		}
		if !matched {
			return "failed", "요청한 알림 규칙이 실제 Prometheus에 적용되지 않았습니다", fmt.Errorf("reviewed rule missing")
		}
		sample, known := sourceNumber(sources["last_sample"])
		value, metricOK := sourceNumber(sources[metric])
		_ = value
		up, upOK := sourceNumber(sources["up"])
		if !known || now.Unix()-int64(sample) > 120 || int64(sample) > now.Unix()+10 || !metricOK || !upOK || up != 1 {
			pending = append(pending, "node_exporter 최신 지표 수집 대기")
		}
	}
	if stack != "prometheus" {
		var logs struct {
			Error string
			Data  struct{ Result []struct{ Values [][]string } }
		}
		if json.Unmarshal(sources["logs"], &logs) != nil || logs.Error != "" {
			return "failed", "Loki 로그 조회 실패", fmt.Errorf("Loki API unavailable")
		}
		hasLogs := false
		for _, stream := range logs.Data.Result {
			if len(stream.Values) > 0 {
				hasLogs = true
			}
		}
		if !hasLogs {
			pending = append(pending, "Loki 최초 journal 로그 수집 대기")
		}
	}
	if len(pending) > 0 {
		return "waiting", strings.Join(pending, " · "), nil
	}
	return "ready", "실제 지표/로그 유입과 요청한 Prometheus 알림 규칙 적용 확인 · 모니터링 화면에서 조회 가능", nil
}
