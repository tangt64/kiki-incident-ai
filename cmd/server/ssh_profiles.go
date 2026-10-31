package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var sshProfileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

type sshProfileState struct {
	Profiles    map[string]sshCredential `json:"profiles"`
	Assignments map[string]string        `json:"assignments"`
}

func (s *sshCredentialStore) loadProfiles() error {
	data, err := os.ReadFile(s.profilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state sshProfileState
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.Profiles != nil {
		s.profiles = state.Profiles
	}
	if state.Assignments != nil {
		s.assignments = state.Assignments
	}
	return nil
}

func (s *sshCredentialStore) persistProfiles() error {
	if err := os.MkdirAll(filepath.Dir(s.profilePath), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(sshProfileState{Profiles: s.profiles, Assignments: s.assignments})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.profilePath), ".ssh-profiles-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := protectSSHCredentialFile(f); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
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
	return os.Rename(f.Name(), s.profilePath)
}

func (s *sshCredentialStore) profileSummaries() map[string]map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]map[string]any{}
	for name, credential := range s.profiles {
		count := 0
		for _, assigned := range s.assignments {
			if assigned == name {
				count++
			}
		}
		out[name] = map[string]any{"user": credential.User, "port": credential.port(), "has_password": credential.Password != "", "has_sudo_password": credential.SudoPassword != "", "nodes": count}
	}
	return out
}

func (s *sshCredentialStore) profileFor(host string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.assignments[host]
}

func (s *sshCredentialStore) saveProfile(name string, value sshCredential) error {
	if !sshProfileNamePattern.MatchString(name) || !sshUserPattern.MatchString(value.User) || value.Port < 0 || value.Port > 65535 || len(value.Password) > 1024 || len(value.SudoPassword) > 1024 || strings.ContainsAny(value.SudoPassword, "\r\n") {
		return errors.New("SSH 프로필 이름·계정·포트를 확인하세요")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value.IdentityFile, value.KeyFingerprint = "", ""
	if value.Password == "" {
		value.Password = s.profiles[name].Password
	}
	if value.SudoPassword == "" {
		value.SudoPassword = s.profiles[name].SudoPassword
	}
	if value.Port == 0 {
		value.Port = s.profiles[name].port()
	}
	s.profiles[name] = value
	return s.persistProfiles()
}

func (s *sshCredentialStore) applyProfile(name string, hosts []string, registered func(string) bool) error {
	if len(hosts) == 0 || len(hosts) > 100 {
		return errors.New("프로필을 적용할 노드를 선택하세요")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[name]; !ok {
		return errors.New("SSH 프로필이 없습니다")
	}
	for _, host := range hosts {
		if !registered(host) {
			return errors.New("등록된 주소가 없는 노드가 포함됐습니다")
		}
	}
	for _, host := range hosts {
		s.assignments[host] = name
	}
	return s.persistProfiles()
}

func (s *sshCredentialStore) removeProfile(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, assigned := range s.assignments {
		if assigned == name {
			return errors.New("노드에 적용 중인 SSH 프로필은 삭제할 수 없습니다")
		}
	}
	if _, ok := s.profiles[name]; !ok {
		return errors.New("SSH 프로필이 없습니다")
	}
	delete(s.profiles, name)
	return s.persistProfiles()
}
