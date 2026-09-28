package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
)

func TestAlwaysOnInspectionPersistsAndReusesAI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := "1"
		query := r.URL.Query().Get("query")
		if strings.Contains(query, "node_cpu_seconds_total") {
			value = "92"
		}
		if strings.Contains(query, "node_memory_MemAvailable") {
			value = "60"
		}
		if strings.Contains(query, "node_filesystem_avail") {
			value = "30"
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"instance":"192.0.2.10:9100"},"value":[123,"%s"]}]}}`, value)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node01", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	called := 0
	m := &Manager{Store: store, Prometheus: collector.Prometheus{Endpoint: server.URL}, Model: "local-test", AIInterval: time.Hour, Analyze: func(_ context.Context, _ core.Incident) (string, error) {
		called++
		return "CPU 상승을 확인했습니다. 원인은 미확정입니다.", nil
	}}
	if err := m.RunOnce(context.Background(), "scheduled"); err != nil {
		t.Fatal(err)
	}
	if err := m.RunOnce(context.Background(), "scheduled"); err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("AI calls: %d", called)
	}
	if incidents := store.List(); len(incidents) != 1 || incidents[0].Key != "node01|monitoring" {
		t.Fatalf("monitoring incident: %+v", incidents)
	}
	reopened, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	items := reopened.Inspections("node01", 10)
	if len(items) != 2 || items[0].Status != "warning" || !items[0].AIUsed || items[0].AIAt.IsZero() || items[0].Metrics["cpu_percent"] != 92 {
		t.Fatalf("inspections: %+v", items)
	}
	if m.Status().LastCount != 1 || m.Status().Running {
		t.Fatalf("status: %+v", m.Status())
	}
}
