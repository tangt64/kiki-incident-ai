package core

import (
	"errors"
	"time"
)

// Policy approval is attached to the exact generated artifact and policy version.
func (s *Store) ApproveAutopilotPolicy(id, fingerprint, version, owner string, approveIncident bool) error {
	if len(fingerprint) != 64 || version == "" || owner == "" {
		return errors.New("valid policy authorization required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if v.Status == "resolved" || v.Demo {
			return errors.New("incident cannot receive policy approval")
		}
		if !approveIncident && (v.Status != "approved" || v.ApprovedBy == "" || v.AutopilotApproved) {
			return errors.New("incident approval required")
		}
		old := *v
		if approveIncident {
			if v.Status != "approved" {
				v.AutopilotApproved = true
			}
			v.Status = "approved"
			if v.ApprovedBy == "" {
				v.ApprovedBy = "KIKI Autopilot / " + owner
			}
		}
		now := time.Now().UTC()
		v.AutoApprovedFingerprint = fingerprint
		v.AutoApprovedAt = &now
		v.AutoApprovedBy = "KIKI Autopilot / " + owner
		v.AutopilotPolicyVersion = version
		if err := s.save(); err != nil {
			*v = old
			return err
		}
		return nil
	}
	return errors.New("incident not found")
}
