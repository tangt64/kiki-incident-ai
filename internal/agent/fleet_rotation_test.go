package agent

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"testing"
)

func TestScheduledFleetRotatesBeyondBatchWithoutOmittingNodes(t *testing.T) {
	s, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	for i := 0; i < 30; i++ {
		s.RegisterNode(fmt.Sprintf("fleet-%02d", i), fmt.Sprintf("10.0.0.%d", i+1))
	}
	seen := map[string]bool{}
	m := &Manager{Store: s, ObserveNode: func(_ context.Context, n core.NodeStatus) NodeObservation {
		seen[n.Host] = true
		return NodeObservation{Metrics: map[string]float64{"cpu_percent": 5, "memory_percent": 20, "disk_percent": 30, "up": 1}, SystemdKnown: true}
	}}
	if e := m.RunOnce(context.Background(), "scheduled"); e != nil {
		t.Fatal(e)
	}
	if len(seen) != 25 {
		t.Fatal("batch not bounded", len(seen))
	}
	if e := m.RunOnce(context.Background(), "scheduled"); e != nil {
		t.Fatal(e)
	}
	if len(seen) != 30 {
		t.Fatal("fleet nodes omitted", len(seen))
	}
	if m.Status().FleetCount != 30 {
		t.Fatal("fleet count incorrect")
	}
}
