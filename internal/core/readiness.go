package core

import "time"

type NodeReadiness struct {
	CredentialID string    `json:"credential_id,omitempty"`
	Journal      bool      `json:"journal"`
	Metrics      bool      `json:"metrics"`
	MetricsAt    time.Time `json:"metrics_at"`
	At           time.Time `json:"at"`
	SSH          bool      `json:"ssh"`
	Sudo         bool      `json:"sudo"`
	Message      string    `json:"message"`
	Address      string    `json:"address"`
	Port         int       `json:"port"`
}

func (s *Store) SaveReadiness(host string, v NodeReadiness) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.NodeReadiness == nil {
		s.state.NodeReadiness = map[string]NodeReadiness{}
	}
	old, ok := s.state.NodeReadiness[host]
	s.state.NodeReadiness[host] = v
	if err := s.save(); err != nil {
		if ok {
			s.state.NodeReadiness[host] = old
		} else {
			delete(s.state.NodeReadiness, host)
		}
		return err
	}
	return nil
}
func (s *Store) Readiness() map[string]NodeReadiness {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := map[string]NodeReadiness{}
	for k, v := range s.state.NodeReadiness {
		result[k] = v
	}
	return result
}
