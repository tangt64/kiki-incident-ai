package core

import "time"

// Existing registrations acquire a stable identity on upgrade. Unknown removal
// dates stay unknown; they must never be fabricated from the migration time.
func (s *Store) migrateNodeIDs() error {
	changed := false
	for i := range s.state.RegisteredNodes {
		n := &s.state.RegisteredNodes[i]
		if n.ID == "" {
			n.ID = newID("node-")
			changed = true
			for j := range s.state.Incidents {
				v := &s.state.Incidents[j]
				if v.Host == n.Host && v.NodeID == "" {
					v.NodeID = n.ID
				}
			}
			for j := range s.state.Inspections {
				v := &s.state.Inspections[j]
				if v.Host == n.Host && v.NodeID == "" {
					v.NodeID = n.ID
				}
			}
			for j := range s.state.Events {
				v := &s.state.Events[j]
				if v.Host == n.Host && v.NodeID == "" {
					v.NodeID = n.ID
				}
			}
		}
	}
	if changed {
		return s.save()
	}
	return nil
}
func (s *Store) nodeIDLocked(host string) string {
	for _, n := range s.state.RegisteredNodes {
		if n.Host == host {
			return n.ID
		}
	}
	return ""
}

func (s *Store) SetObservationFreshness(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observationFreshness = d
}
func (s *Store) observationFreshnessLocked() time.Duration {
	if s.observationFreshness < 3*time.Minute {
		return 3 * time.Minute
	}
	return s.observationFreshness
}

// Empty IDs from pre-registration observation remain compatible only during the
// first registration. After deletion/re-registration they are always historical.
func IncidentMatchesNode(v Incident, n NodeStatus) bool {
	return n.Registered && n.Host == v.Host && (v.NodeID == n.NodeID || v.NodeID == "" && !n.PreviousRegistration)
}
func (s *Store) matchesNodeIDLocked(host, id string) bool {
	current := s.nodeIDLocked(host)
	return current == id || id == "" && s.state.RemovedNodeTimes[host].IsZero()
}
func (s *Store) adoptNodeRecordsLocked(n RegisteredNode) {
	s.state.Incidents = append([]Incident(nil), s.state.Incidents...)
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.Host == n.Host && v.NodeID == "" {
			v.NodeID = n.ID
		}
	}
	s.state.Events = append([]Event(nil), s.state.Events...)
	for i := range s.state.Events {
		v := &s.state.Events[i]
		if v.Host == n.Host && v.NodeID == "" {
			v.NodeID = n.ID
		}
	}
	s.state.Inspections = append([]NodeInspection(nil), s.state.Inspections...)
	for i := range s.state.Inspections {
		v := &s.state.Inspections[i]
		if v.Host == n.Host && v.NodeID == "" {
			v.NodeID = n.ID
		}
	}
}

func (s *Store) eventNodeIDLocked(host string, at time.Time) string {
	for _, n := range s.state.RegisteredNodes {
		if n.Host == host {
			if !s.state.RemovedNodeTimes[host].IsZero() && !n.RegisteredAt.IsZero() && at.Before(n.RegisteredAt) {
				return "history-" + n.ID
			}
			return n.ID
		}
	}
	return ""
}
