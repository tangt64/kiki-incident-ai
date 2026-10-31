package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMonitoringStagesAreIndependentAndRequireActualRulesAndHistory(t *testing.T) {
	now := time.Now()
	c := monitoringConfiguration{Host: "node-1", Stack: "prometheus", Metric: "cpu_percent", PromQL: "x >= 90", Duration: "5m"}
	number := func(value string) json.RawMessage {
		return json.RawMessage(`{"data":{"result":[{"value":[0,"` + value + `"]}]}}`)
	}
	sources := map[string]json.RawMessage{"cpu_percent": number("12"), "up": number("1"), "last_sample": number(strconv.FormatInt(now.Unix(), 10)), "rules": json.RawMessage(`{"data":{"groups":[{"rules":[{"name":"KikiNodeThreshold","query":"x >= 90","duration":60,"labels":{"kiki_host":"node-1"}}]}]}}`)}
	stages := monitoringProgress(c, sources, now)
	if stages[1].Status != "complete" || stages[2].Status != "failed" || stages[3].Status != "waiting" {
		t.Fatalf("unexpected stages %+v", stages)
	}
	sources["rules"] = json.RawMessage(strings.ReplaceAll(string(sources["rules"]), `"duration":60`, `"duration":300`))
	stages = monitoringProgress(c, sources, now)
	if stages[2].Status != "complete" || stages[3].Status != "waiting" {
		t.Fatal(stages)
	}
	sources["history"] = json.RawMessage(`{"data":{"result":[{"values":[[` + strconv.FormatInt(now.Unix(), 10) + `,"12"]]}]}}`)
	stages = monitoringProgress(c, sources, now)
	if stages[3].Status != "ready" {
		t.Fatal("actual history not connected", stages)
	}
	sources["last_sample"] = number("0")
	stages = monitoringProgress(c, sources, now)
	if stages[1].Status == "complete" || stages[2].Status != "complete" {
		t.Fatal("stale collection hidden behind valid rule", stages)
	}
}

func TestLokiStagesDoNotClaimPrometheusRuleApplication(t *testing.T) {
	sources := map[string]json.RawMessage{"logs": json.RawMessage(`{"data":{"result":[{"values":[["1","entry"]]}]}}`)}
	stages := monitoringProgress(monitoringConfiguration{Host: "node-1", Stack: "loki"}, sources, time.Now())
	if stages[1].Status != "complete" || stages[2].Status != "not_applicable" || stages[3].Status != "ready" {
		t.Fatal(stages)
	}
}

func TestMetricHistorySelectionUsesFixedQueriesAndPreservesSavedIntent(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.1")
	mux := http.NewServeMux()
	calls := 0
	c := registerMonitoringLive(mux, store, nil, "admin", func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		calls++
		if !strings.Contains(args[2], `queries['"'"'cpu_percent'"'"']`) {
			t.Fatal("CPU history query not selected")
		}
		return []byte(`{}`), nil
	})
	c.executor = &observabilityExecutor{runs: []observabilityRun{{Host: "node-1", Mode: "execute", Configuration: monitoringConfiguration{Host: "node-1", Stack: "prometheus", Metric: "memory_percent", PromQL: "memory >= 90", Duration: "5m", Installed: true}}}}
	r := httptest.NewRequest("GET", "/api/observability/live?host=node-1&metric=cpu_percent", nil)
	r.Header.Set("X-Incident-Token", "admin")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var body struct {
		Metric        string
		Configuration monitoringConfiguration
	}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body.Metric != "cpu_percent" || body.Configuration.Metric != "memory_percent" {
		t.Fatal("viewing another graph changed saved rule", w.Body.String())
	}
	r = httptest.NewRequest("GET", "/api/observability/live?host=node-1&metric=arbitrary_query", nil)
	r.Header.Set("X-Incident-Token", "admin")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 400 || calls != 1 {
		t.Fatal("unsupported query sent to node")
	}
}
