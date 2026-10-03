package agent

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestLiveObservationOverridesOpenIncidentAndLossIsUnknown(t *testing.T) {
	store, _ := core.Open(t.TempDir() + "/data.json")
	store.RegisterNode("remote", "192.0.2.12")
	store.Ingest(strings.NewReader(`{"MESSAGE":"nginx failed to start","UNIT":"nginx.service","PRIORITY":"3"}`), "journal", "remote", 1)
	store.Correlate()
	m := Manager{Store: store, ObserveNode: func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{SystemdKnown: true, Metrics: map[string]float64{"up": 1, "memory_percent": 42}}
	}}
	check, err := m.InspectNode(context.Background(), "remote")
	if err != nil || check.Status != "normal" || store.Nodes()[0].ActiveIncidents != 1 {
		t.Fatal(check, err)
	}
	m.ObserveNode = func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{Errors: []string{"SSH unavailable"}}
	}
	check, err = m.InspectNode(context.Background(), "remote")
	if err != nil || check.Status != "unknown" {
		t.Fatal(check, err)
	}
	m.ObserveNode = func(context.Context, core.NodeStatus) NodeObservation {
		return NodeObservation{SystemdKnown: true, Evidence: []core.Evidence{{Time: time.Now(), Source: "systemd", Message: "nginx.service failed"}}}
	}
	check, _ = m.InspectNode(context.Background(), "remote")
	if check.Status != "critical" {
		t.Fatal(check)
	}
}
