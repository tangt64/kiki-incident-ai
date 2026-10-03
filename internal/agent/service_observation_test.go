package agent

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestCurrentFailedServicesBecomeUnitIncidentsAndMetricsRemainSeparate(t *testing.T) {
	store, _ := core.Open(t.TempDir() + "/data.json")
	store.RegisterNode("node", "192.0.2.10")
	m := Manager{Store: store, ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{SystemdKnown: true, Metrics: map[string]float64{"cpu_percent": 95, "up": 1}, Evidence: []core.Evidence{{Time: time.Now().UTC(), Source: "systemd", Message: "실패한 서비스: app.service loaded failed failed App"}, {Time: time.Now().UTC(), Source: "systemd", Message: "실패한 서비스: api.service loaded failed failed API"}, {Time: time.Now().UTC(), Source: "prometheus", Message: "cpu_percent: 95"}}}
	}}
	for n := 0; n < 2; n++ {
		if err := m.RunOnce(context.Background(), "scheduled"); err != nil {
			t.Fatal(err)
		}
	}
	items := store.List()
	if len(items) != 3 {
		t.Fatalf("expected two services and one resource alert: %+v", items)
	}
	for _, i := range items {
		if i.Key == "node|monitoring" {
			for _, e := range i.Evidence {
				if e.Source == "systemd" {
					t.Fatal("service evidence mixed into resource alert")
				}
			}
			continue
		}
		if i.Unit != "app.service" && i.Unit != "api.service" {
			t.Fatal(i.Unit)
		}
		if !strings.Contains(i.Evidence[0].Message, "failed") {
			t.Fatal("real failed observation lost")
		}
	}
}

func TestFailedServiceNotCreatedFromUnknownSystemdOrUnsafeUnit(t *testing.T) {
	store, _ := core.Open(t.TempDir() + "/data.json")
	store.RegisterNode("node", "192.0.2.10")
	m := Manager{Store: store, ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{Evidence: []core.Evidence{{Time: time.Now(), Source: "systemd", Message: "app.service failed"}}}
	}}
	m.RunOnce(context.Background(), "scheduled")
	if len(store.List()) != 0 {
		t.Fatal("unknown systemd created executable target")
	}
}
