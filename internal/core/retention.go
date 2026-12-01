package core

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type EventRetention struct {
	Days              int   `json:"days"`
	MaxEvents         int   `json:"max_events"`
	ArchiveLimitBytes int64 `json:"archive_limit_bytes"`
}

func retentionPolicy() EventRetention {
	policy := EventRetention{30, 5000, 100 * 1024 * 1024}
	if n, e := strconv.Atoi(os.Getenv("INCIDENT_EVENT_RETENTION_DAYS")); e == nil && n > 0 && n <= 3650 {
		policy.Days = n
	}
	if n, e := strconv.Atoi(os.Getenv("INCIDENT_EVENT_RETENTION_MAX")); e == nil && n > 0 && n <= 1000000 {
		policy.MaxEvents = n
	}
	if n, e := strconv.ParseInt(os.Getenv("INCIDENT_EVENT_ARCHIVE_LIMIT_BYTES"), 10, 64); e == nil && n >= 100*1024*1024 && n <= 10*1024*1024*1024 {
		policy.ArchiveLimitBytes = n
	}
	return policy
}

type EventArchive struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	info  os.FileInfo
}

func (s *Store) EventArchives() ([]EventArchive, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eventArchivesLocked()
}

func validEventArchiveName(name string) bool {
	return strings.HasPrefix(name, "events-") && strings.HasSuffix(name, ".json.gz") && !strings.ContainsAny(name, "/\\")
}

func (s *Store) eventArchivesLocked() ([]EventArchive, error) {
	dir := s.path + ".event-archives"
	root, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return []EventArchive{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !root.IsDir() {
		return nil, fmt.Errorf("event archive path is not a directory")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	result := []EventArchive{}
	for _, file := range files {
		if validEventArchiveName(file.Name()) && file.Type().IsRegular() {
			info, e := file.Info()
			if e != nil {
				return nil, e
			}
			if info.Mode().IsRegular() {
				result = append(result, EventArchive{Name: file.Name(), Bytes: info.Size(), info: info})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name > result[j].Name })
	return result, nil
}
func (s *Store) OpenEventArchive(name string) (*os.File, error) {
	if !validEventArchiveName(name) {
		return nil, fmt.Errorf("invalid archive name")
	}
	return os.Open(filepath.Join(s.path+".event-archives", name))
}
func (s *Store) Retention() EventRetention { return retentionPolicy() }
func (s *Store) retainEventsLocked() error {
	policy := retentionPolicy()
	cutoff := time.Now().UTC().AddDate(0, 0, -policy.Days)
	needed := len(s.state.Events) > policy.MaxEvents
	if !needed {
		for _, event := range s.state.Events {
			if event.Time.Before(cutoff) {
				needed = true
				break
			}
		}
	}
	if !needed {
		return nil
	}
	ordered := append([]Event(nil), s.state.Events...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Time.Before(ordered[j].Time) })
	prune := 0
	for prune < len(ordered) && (ordered[prune].Time.Before(cutoff) || len(ordered)-prune > policy.MaxEvents) {
		prune++
	}
	if prune == 0 {
		return nil
	}
	var payload bytes.Buffer
	writer := gzip.NewWriter(&payload)
	if err := json.NewEncoder(writer).Encode(ordered[:prune]); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	archives, err := s.eventArchivesLocked()
	if err != nil {
		return err
	}
	total := int64(payload.Len())
	for _, a := range archives {
		total += a.Bytes
	}
	if total > policy.ArchiveLimitBytes {
		return fmt.Errorf("event archive limit reached; export and remove archived files before collecting more events")
	}
	dir := s.path + ".event-archives"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "events-*.json.gz")
	if err != nil {
		return err
	}
	name := file.Name()
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(name)
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	if _, err := file.Write(payload.Bytes()); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	ok = true
	for _, event := range ordered[:prune] {
		s.state.ArchivedEventKeys = append(s.state.ArchivedEventKeys, eventIdentity(event))
	}
	if len(s.state.ArchivedEventKeys) > 100000 {
		s.state.ArchivedEventKeys = append([]string(nil), s.state.ArchivedEventKeys[len(s.state.ArchivedEventKeys)-100000:]...)
	}
	s.state.Events = ordered[prune:]
	return nil
}

func (s *Store) ApplyEventRetention() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.retainEventsLocked(); err != nil {
		return err
	}
	return s.save()
}
func eventIdentity(event Event) string {
	return eventDigest(fmt.Sprintf("%s\x00%s\x00%d\x00%s", event.Host, event.Unit, event.Time.UnixMicro(), event.Message))
}
