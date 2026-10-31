// Package adminmail sends bounded administrator notices, never recovery commands.
package adminmail

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Event contains identifiers only. The relay owns recipient and mail content.
type Event struct {
	ID            string `json:"event_id"`
	Kind          string `json:"kind"`
	ProfileID     string `json:"profile_id"`
	ObservationID string `json:"observation_id"`
	State         string `json:"state"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

func (e Event) Validate() error {
	if !identifier.MatchString(e.ID) || e.State != "awaiting_approval" {
		return errors.New("invalid notice identity or state")
	}
	if e.Kind == "integration_test" {
		if e.ProfileID != "" || e.ObservationID != "" {
			return errors.New("test cannot impersonate observed resources")
		}
		return nil
	}
	if e.Kind != "service_observation" || !identifier.MatchString(e.ProfileID) || !identifier.MatchString(e.ObservationID) {
		return errors.New("invalid observation notice")
	}
	return nil
}
func (e Event) Canonical(timestamp string) string {
	return strings.Join([]string{"incident-admin-mail-v1", timestamp, e.ID, e.Kind, e.ProfileID, e.ObservationID, e.State}, "\n")
}
func (e Event) Signature(timestamp string, key []byte) string {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(e.Canonical(timestamp)))
	return hex.EncodeToString(h.Sum(nil))
}
