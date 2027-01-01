package core

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const activeEvidenceLimit = 200

// Old evidence is retained on disk; diagnosis uses the most recent observations.
// The consumed-ID ledger prevents retained events from becoming new incidents.
func (s *Store) CompactEvidence() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	for _, id := range s.state.CorrelatedEventIDs {
		seen[id] = true
	}
	for _, v := range s.state.Incidents {
		for _, e := range v.Evidence {
			seen[e.EventID] = true
		}
	}
	s.state.CorrelatedEventIDs = nil
	for _, e := range s.state.Events {
		if seen[e.ID] {
			s.state.CorrelatedEventIDs = append(s.state.CorrelatedEventIDs, e.ID)
		}
	}
	if err := s.compactEvidenceLocked(); err != nil {
		return err
	}
	return s.save()
}
func (s *Store) compactEvidenceLocked() error {
	dir := s.path + ".evidence-archives"
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if len(v.Evidence) <= activeEvidenceLimit*2 {
			continue
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		f, err := os.CreateTemp(dir, "evidence-*.json.gz")
		if err != nil {
			return err
		}
		if err = f.Chmod(0600); err != nil {
			f.Close()
			os.Remove(f.Name())
			return err
		}
		prune := len(v.Evidence) - activeEvidenceLimit
		z := gzip.NewWriter(f)
		enc := json.NewEncoder(z)
		for _, e := range v.Evidence[:prune] {
			if err = enc.Encode(e); err != nil {
				break
			}
		}
		if closeErr := z.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(f.Name())
			return err
		}
		levels := map[string]bool{}
		for _, l := range v.ArchivedEvidenceLevels {
			levels[l] = true
		}
		for _, e := range v.Evidence[:prune] {
			if e.Source == "systemd" || e.MemoryPressure || e.RootDiskPressure {
				v.ArchivedServiceEvidence = true
			}
			levels[e.Severity] = true
			if e.Source == "demo-live" {
				v.EvidenceLiveDemo = true
			}
		}
		v.ArchivedEvidenceLevels = nil
		for l := range levels {
			v.ArchivedEvidenceLevels = append(v.ArchivedEvidenceLevels, l)
		}
		sort.Strings(v.ArchivedEvidenceLevels)
		v.EvidenceArchives = append(v.EvidenceArchives, filepath.Base(f.Name()))
		v.ArchivedEvidenceCount += prune
		v.Evidence = append([]Evidence(nil), v.Evidence[prune:]...)
	}
	return nil
}
func (s *Store) EvidencePage(id string, offset, limit int) ([]Evidence, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset < 0 || limit < 1 || limit > 200 {
		return nil, 0, fmt.Errorf("offset >= 0 and limit 1..200 required")
	}
	var v *Incident
	for i := range s.state.Incidents {
		if s.state.Incidents[i].ID == id {
			v = &s.state.Incidents[i]
			break
		}
	}
	if v == nil {
		return nil, 0, os.ErrNotExist
	}
	total := v.ArchivedEvidenceCount + len(v.Evidence) + len(v.ClusterEvidence)
	result := []Evidence{}
	index := 0
	for _, name := range v.EvidenceArchives {
		if filepath.Base(name) != name {
			return nil, total, fmt.Errorf("invalid evidence archive")
		}
		f, err := os.Open(filepath.Join(s.path+".evidence-archives", name))
		if err != nil {
			return nil, total, err
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, total, err
		}
		dec := json.NewDecoder(z)
		for dec.More() {
			var e Evidence
			if err = dec.Decode(&e); err != nil {
				break
			}
			if index >= offset {
				result = append(result, e)
			}
			index++
			if len(result) >= limit {
				break
			}
		}
		z.Close()
		f.Close()
		if err != nil {
			return nil, total, err
		}
		if len(result) >= limit {
			return result, total, nil
		}
	}
	for _, e := range v.Evidence {
		if index >= offset {
			result = append(result, e)
		}
		index++
		if len(result) >= limit {
			break
		}
	}
	for _, e := range v.ClusterEvidence {
		if len(result) >= limit {
			break
		}
		if index >= offset {
			result = append(result, e)
		}
		index++
	}
	return result, total, nil
}

// Snapshot only a small preview under the lock. Lists do not clone journals.
func (s *Store) ListPreviews() []Incident {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Incident, 0, len(s.state.Incidents))
	for _, v := range s.state.Incidents {
		v.ResponseDecision = s.effectiveResponseDecision(v)
		levels := map[string]bool{}
		for _, l := range v.ArchivedEvidenceLevels {
			levels[l] = true
		}
		for _, e := range v.Evidence {
			levels[e.Severity] = true
			if e.Source == "demo-live" {
				v.EvidenceLiveDemo = true
			}
		}
		v.ArchivedEvidenceLevels = nil
		for l := range levels {
			v.ArchivedEvidenceLevels = append(v.ArchivedEvidenceLevels, l)
		}
		sort.Strings(v.ArchivedEvidenceLevels)
		n := len(v.Evidence)
		start := n - 3
		if start < 0 {
			start = 0
		}
		v.ArchivedEvidenceCount += start
		v.Evidence = append([]Evidence{}, v.Evidence[start:]...)
		v.EvidenceArchives = nil
		v.RunbookRuns = append([]RunbookRun(nil), v.RunbookRuns...)
		for i := range v.RunbookRuns {
			v.RunbookRuns[i].Output = ""
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}
