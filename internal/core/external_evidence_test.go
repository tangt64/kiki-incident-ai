package core

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestClusterAttachmentPreservesPrimaryEvidenceAndFreshness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-time.Hour)
	incident := Incident{ID: "fixture", Host: "linux", Unit: "app.service", Status: "open", LastSeen: old,
		Evidence: []Evidence{{EventID: "systemd-first", Time: old, Source: "systemd"}}}
	store.state.Incidents = []Incident{incident}
	_, reason := IncidentScope(incident, true, now)
	for i := range 125 {
		row := Evidence{EventID: fmt.Sprintf("cluster-%d", i), Source: "cluster-kubernetes", Time: old}
		for range 2 {
			incident, err = store.RecordClusterEvidence("fixture", "kubernetes", "lab", "web", "", []Evidence{row}, now)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	incident, _ = reopened.Get(incident.ID)
	_, after := IncidentScope(incident, true, now)
	if !incident.LastSeen.Equal(old) || incident.ClusterObservedAt == nil || !incident.ClusterObservedAt.Equal(now) ||
		reason != after || len(incident.Evidence) != 1 || len(incident.ClusterEvidence) != 100 || incident.ClusterEvidenceVersion != 125 {
		t.Fatalf("scope or evidence changed: %+v", incident)
	}
	rows, total, err := reopened.EvidencePage(incident.ID, 0, 200)
	if err != nil || total != 101 || len(rows) != total || rows[0].EventID != "systemd-first" {
		t.Fatalf("mixed evidence page: %d %v", total, err)
	}
}

func TestLegacyClusterAttachmentDoesNotRefreshLinuxIncident(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-time.Hour)
	store.state.Incidents = []Incident{{ID: "legacy", Host: "linux", Unit: "app.service", LastSeen: now, Evidence: []Evidence{
		{EventID: "node", Source: "journal", Time: old}, {EventID: "cluster", Source: "cluster-openstack", Time: now},
	}}}
	if err := store.save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	incident, _ := reopened.Get("legacy")
	if !incident.LastSeen.Equal(old) || incident.ClusterObservedAt == nil || !incident.ClusterObservedAt.Equal(now) ||
		len(incident.Evidence) != 1 || len(incident.ClusterEvidence) != 1 {
		t.Fatalf("legacy evidence was not separated: %+v", incident)
	}
}
