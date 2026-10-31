package agent

import (
	"testing"
	"time"
)

func TestFleetDisplayFreshnessTracksRotationWithoutChangingActionChecks(t *testing.T) {
	m := &Manager{Interval: time.Minute, fleetCount: 100, lastRoundDuration: 20 * time.Second}
	if got := m.inspectionFreshnessLocked(); got != 380*time.Second {
		t.Fatal(got)
	}
	m.fleetCount = 1
	if got := m.inspectionFreshnessLocked(); got != 3*time.Minute {
		t.Fatal(got)
	}
}
