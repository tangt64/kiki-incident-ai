package collector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrometheusSnapshot(t *testing.T) {
	queries := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			t.Errorf("path: %s", r.URL.Path)
		}
		queries = append(queries, r.URL.Query().Get("query"))
		value := "1"
		if strings.Contains(queries[len(queries)-1], "node_cpu_seconds_total") {
			value = "75.5"
		}
		if strings.Contains(queries[len(queries)-1], "node_memory_MemAvailable") {
			value = "62.0"
		}
		if strings.Contains(queries[len(queries)-1], "node_filesystem_avail") {
			value = "83.0"
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"instance":"node01:9100"},"value":[123,"%s"]}]}}`, value)
	}))
	defer server.Close()
	metrics, err := (Prometheus{Endpoint: server.URL}).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 4 || len(metrics) != 1 || metrics[0].Up == nil || *metrics[0].Up != 1 || metrics[0].CPUPercent == nil || *metrics[0].CPUPercent != 75.5 || metrics[0].DiskPercent == nil || *metrics[0].DiskPercent != 83 {
		t.Fatalf("metrics: %+v, queries: %v", metrics, queries)
	}
}

func TestPrometheusRejectsRemoteHTTP(t *testing.T) {
	if _, err := (Prometheus{Endpoint: "http://192.0.2.10:9090"}).Snapshot(context.Background()); err == nil {
		t.Fatal("remote plaintext accepted")
	}
}
