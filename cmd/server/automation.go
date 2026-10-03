package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type automationConfig struct {
	Burst              bool      `json:"burst"`
	PrioritizeCritical bool      `json:"prioritize_critical"`
	PolicyApprovedBy   string    `json:"policy_approved_by,omitempty"`
	PolicyApprovedAt   time.Time `json:"policy_approved_at,omitempty"`
	PolicyVersion      string    `json:"policy_version,omitempty"`
	NonSystemd         bool      `json:"non_systemd"`
	Enabled            bool      `json:"enabled"`
	Mode               string    `json:"mode,omitempty"`
	Paused             bool      `json:"paused,omitempty"`
	Hosts              []string  `json:"hosts,omitempty"`
	ExcludedServices   []string  `json:"excluded_services,omitempty"`
	StartHour          int       `json:"start_hour,omitempty"`
	EndHour            int       `json:"end_hour,omitempty"`
}

type automationSettings struct {
	mu    sync.RWMutex
	path  string
	value automationConfig
}

func openAutomationSettings(path string) (*automationSettings, error) {
	s := &automationSettings{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.value); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *automationSettings) get() automationConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.value
	v.Hosts = append([]string{}, v.Hosts...)
	v.ExcludedServices = append([]string{}, v.ExcludedServices...)
	return v
}

func (s *automationSettings) save(value automationConfig) error {
	if value.Mode != "" && value.Mode != "automatic" && value.Mode != "observe" && value.Mode != "repair_first" && value.Mode != "autonomous" {
		return errors.New("지원하지 않는 오토파일럿 모드입니다")
	}
	if value.StartHour < 0 || value.StartHour > 23 || value.EndHour < 0 || value.EndHour > 23 {
		return errors.New("실행 시간은 0~23시여야 합니다")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".automation-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.value = value
	return nil
}
func (v automationConfig) prioritize() bool {
	return v.Burst || v.PrioritizeCritical || v.Mode == "repair_first"
}
func (v automationConfig) policyAuthorized() bool {
	return v.PolicyVersion != "" && v.PolicyApprovedBy != "" && !v.PolicyApprovedAt.IsZero()
}
