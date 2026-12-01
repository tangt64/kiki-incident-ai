package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"
)

// The completion record is outside the directory mounted by the worker.
// Replaying it only updates records. It never starts an executor.
type museumCompletion struct {
	Fingerprint   string                    `json:"fingerprint"`
	Status        string                    `json:"status"`
	Output        string                    `json:"output"`
	ExitCode      int                       `json:"exit_code"`
	PlanChanges   []museumPlanChange        `json:"plan_changes,omitempty"`
	PlanHash      string                    `json:"plan_hash,omitempty"`
	StateHash     string                    `json:"state_hash,omitempty"`
	FinishedAt    time.Time                 `json:"finished_at"`
	RecoveryAfter *museumServiceObservation `json:"recovery_after,omitempty"`
}

func (c museumCompletion) apply(j *museumJob) bool {
	if c.Fingerprint != j.Fingerprint || c.FinishedAt.Before(j.UpdatedAt) {
		return false
	}
	switch j.Status {
	case "checking":
		if c.Status != "checked" && c.Status != "check_failed" && c.Status != "interrupted" {
			return false
		}
	case "executing":
		if c.Status != "succeeded" && c.Status != "failed" && c.Status != "interrupted" {
			return false
		}
	default:
		return false
	}
	j.Status, j.Output, j.ExitCode = c.Status, c.Output, c.ExitCode
	j.PlanChanges, j.PlanHash, j.StateHash = c.PlanChanges, c.PlanHash, c.StateHash
	j.UpdatedAt = c.FinishedAt
	j.RecoveryAfter = c.RecoveryAfter
	if c.Status == "checked" && c.PlanHash != "" {
		j.PlanGeneratedAt = &c.FinishedAt
	}
	return true
}

func (s *museumService) completionPath(id string) string {
	return filepath.Join(s.path+".results", id+".json")
}

func (s *museumService) removeCompletion(id string) {
	if museumJobIDPattern.MatchString(id) {
		if err := os.Remove(s.completionPath(id)); err != nil && !os.IsNotExist(err) {
			log.Printf("Museum 결과 보관 파일 정리 실패: %v", err)
		}
	}
}

func (s *museumService) restoreCompletion(job *museumJob) bool {
	if !museumJobIDPattern.MatchString(job.ID) {
		return false
	}
	data, err := museumReadRegular(s.completionPath(job.ID))
	if err != nil {
		return false
	}
	var result museumCompletion
	return json.Unmarshal(data, &result) == nil && result.apply(job)
}

func (s *museumService) finishJob(job museumJob, result museumCompletion) {
	if err := writeMuseumJSON(s.completionPath(job.ID), result); err != nil {
		log.Printf("Museum 작업 결과 임시 보관 실패: %v", err)
	}
	if err := s.commitCompletion(job.ID, result); err != nil {
		s.mu.Lock()
		s.pendingResults[job.ID] = result
		s.mu.Unlock()
		log.Printf("Museum 작업 결과 저장 실패: %v", err)
	}
}

func (s *museumService) commitCompletion(id string, result museumCompletion) error {
	err := s.edit(func(d *museumData) error {
		job := museumFindJob(d, id)
		if job == nil || !result.apply(job) {
			return errors.New("현재 작업과 저장할 결과가 일치하지 않습니다")
		}
		return nil
	})
	if err == nil {
		s.removeCompletion(id)
		s.mu.Lock()
		delete(s.pendingResults, id)
		s.mu.Unlock()
	}
	return err
}

func (s *museumService) tryMuseumMaintenance() (func(), bool) {
	held := 0
	release := func() {
		for ; held > 0; held-- {
			<-s.busy
		}
	}
	for held < cap(s.busy) {
		select {
		case s.busy <- struct{}{}:
			held++
		default:
			release()
			return nil, false
		}
	}
	return release, true
}

func (s *museumService) retryCompletions() {
	release, ok := s.tryMuseumMaintenance()
	if !ok {
		return
	}
	defer release()
	s.mu.Lock()
	results := make(map[string]museumCompletion, len(s.pendingResults))
	for id, result := range s.pendingResults {
		results[id] = result
	}
	s.mu.Unlock()
	for id, result := range results {
		if err := s.commitCompletion(id, result); err != nil {
			log.Printf("Museum 작업 결과 다시 저장 실패: %v", err)
		}
	}
}

func (s *museumService) visibleJobLocked(job museumJob) museumJob {
	if _, pending := s.pendingResults[job.ID]; pending && (job.Status == "checking" || job.Status == "executing") {
		job.Status = "result_pending"
		job.Output = "작업 결과 저장에 실패해 다시 시도 중입니다. 대상의 실제 상태를 먼저 확인하세요."
	}
	return job
}
