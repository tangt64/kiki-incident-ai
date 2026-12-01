package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	EventArchiveWarningPercent = 80
	eventArchiveTargetPercent  = 70
)

var ErrEventArchiveCleanupChanged = errors.New("event archive cleanup preview is stale")

type EventArchiveCleanupPlan struct {
	Revision     string         `json:"revision"`
	Files        []EventArchive `json:"files"`
	ArchiveBytes int64          `json:"archive_bytes"`
	LimitBytes   int64          `json:"limit_bytes"`
	TargetBytes  int64          `json:"target_bytes"`
	ReclaimBytes int64          `json:"reclaim_bytes"`
}

type EventArchiveCleanupResult struct {
	Removed        int   `json:"removed"`
	ReclaimedBytes int64 `json:"reclaimed_bytes"`
	RemainingBytes int64 `json:"remaining_bytes"`
	Incomplete     bool  `json:"incomplete"`
}

func (s *Store) PreviewEventArchiveCleanup() (EventArchiveCleanupPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eventArchiveCleanupPlanLocked()
}

func (s *Store) eventArchiveCleanupPlanLocked() (EventArchiveCleanupPlan, error) {
	limit := retentionPolicy().ArchiveLimitBytes
	plan := EventArchiveCleanupPlan{LimitBytes: limit, TargetBytes: limit * eventArchiveTargetPercent / 100, Files: []EventArchive{}}
	archives, err := s.eventArchivesLocked()
	if err != nil {
		return plan, err
	}
	var revision strings.Builder
	fmt.Fprintln(&revision, limit)
	for _, file := range archives {
		plan.ArchiveBytes += file.Bytes
		fmt.Fprintf(&revision, "%q %d %d\n", file.Name, file.Bytes, file.info.ModTime().UnixNano())
	}
	if plan.ArchiveBytes < limit*EventArchiveWarningPercent/100 {
		return plan, nil
	}
	sort.SliceStable(archives, func(i, j int) bool {
		return archives[i].info.ModTime().Before(archives[j].info.ModTime())
	})
	for _, file := range archives {
		if plan.ArchiveBytes-plan.ReclaimBytes <= plan.TargetBytes {
			break
		}
		if file.Bytes > 0 {
			plan.Files = append(plan.Files, file)
			plan.ReclaimBytes += file.Bytes
		}
	}
	plan.Revision = eventDigest(revision.String())
	return plan, nil
}

// CleanEventArchives applies only the reviewed set, serialized with retention.
func (s *Store) CleanEventArchives(revision string) (EventArchiveCleanupResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := EventArchiveCleanupResult{}
	plan, err := s.eventArchiveCleanupPlanLocked()
	if err != nil {
		return result, err
	}
	result.RemainingBytes = plan.ArchiveBytes
	if revision == "" || revision != plan.Revision || len(plan.Files) == 0 {
		return result, ErrEventArchiveCleanupChanged
	}
	for _, file := range plan.Files {
		path := filepath.Join(s.path+".event-archives", file.Name)
		current, err := os.Lstat(path)
		if err == nil && current.Mode().IsRegular() && os.SameFile(file.info, current) &&
			current.Size() == file.Bytes && current.ModTime().Equal(file.info.ModTime()) {
			err = os.Remove(path)
			if err == nil {
				result.Removed++
				result.ReclaimedBytes += file.Bytes
				result.RemainingBytes -= file.Bytes
				continue
			}
		}
		result.Incomplete = true
		break
	}
	return result, nil
}
