package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

const museumActiveHistoryLimit = 200
const museumArtifactRetention = 7 * 24 * time.Hour
const museumPlanReviewWindow = 24 * time.Hour

var museumJobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var museumAuditFilePattern = regexp.MustCompile(`^[0-9]{20}-[0-9a-f]{32}\.json$`)

func museumPlanDeadline(j museumJob) time.Time {
	generated := j.UpdatedAt
	if j.PlanGeneratedAt != nil {
		generated = *j.PlanGeneratedAt
	}
	return generated.Add(museumPlanReviewWindow)
}

type museumJobAudit struct {
	ID             string     `json:"id"`
	IncidentID     string     `json:"incident_id,omitempty"`
	TemplateID     string     `json:"template_id"`
	Template       string     `json:"template"`
	AssetID        string     `json:"asset_id"`
	AssetVersion   int        `json:"asset_version"`
	AssetSHA256    string     `json:"asset_sha256"`
	InventoryID    string     `json:"inventory_id,omitempty"`
	Workspace      string     `json:"workspace"`
	Engine         string     `json:"engine"`
	Status         string     `json:"status"`
	NodeIDs        []string   `json:"node_ids"`
	Fingerprint    string     `json:"fingerprint"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ApprovedAt     time.Time  `json:"approved_at"`
	ApprovedBy     string     `json:"approved_by"`
	PlanApprovedAt *time.Time `json:"plan_approved_at,omitempty"`
	PlanApprovedBy string     `json:"plan_approved_by,omitempty"`
	PlanSHA256     string     `json:"plan_sha256,omitempty"`
	ExitCode       int        `json:"exit_code"`
}

func museumTerminal(j museumJob, now time.Time) bool {
	switch j.Status {
	case "succeeded", "failed", "interrupted":
		return true
	case "approved", "check_failed":
		return !j.ApprovedAt.IsZero() && now.Sub(j.ApprovedAt) > 15*time.Minute
	case "checked":
		if j.Snapshot.Asset.Engine == "opentofu" {
			return !now.Before(museumPlanDeadline(j))
		}
		return !j.ApprovedAt.IsZero() && now.Sub(j.ApprovedAt) > 15*time.Minute
	}
	return false
}

func (s *museumService) auditDirectory() string { return s.path + ".audit" }

func (s *museumService) archiveJob(j museumJob) error {
	if !museumJobIDPattern.MatchString(j.ID) || j.UpdatedAt.UnixNano() < 0 {
		return errors.New("감사 기록 작업 식별자가 올바르지 않습니다")
	}
	row := museumJobAudit{
		ID: j.ID, IncidentID: j.IncidentID, TemplateID: j.TemplateID, Template: j.Snapshot.Template.Name,
		AssetID: j.Snapshot.Asset.ID, AssetVersion: j.Snapshot.Version.Number, AssetSHA256: j.Snapshot.Version.SHA256,
		InventoryID: j.Snapshot.Template.InventoryID, Workspace: j.Snapshot.Template.Workspace,
		Engine: j.Snapshot.Asset.Engine, Status: j.Status, Fingerprint: j.Fingerprint,
		CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt, ApprovedAt: j.ApprovedAt, ApprovedBy: j.ApprovedBy,
		PlanApprovedAt: j.PlanApprovedAt, PlanApprovedBy: j.PlanApprovedBy, PlanSHA256: j.ApprovedPlanHash,
		ExitCode: j.ExitCode,
	}
	for _, target := range j.Snapshot.Targets {
		row.NodeIDs = append(row.NodeIDs, target.NodeID)
	}
	name := fmt.Sprintf("%020d-%s.json", j.UpdatedAt.UnixNano(), j.ID)
	return writeMuseumJSON(filepath.Join(s.auditDirectory(), name), row)
}

func (s *museumService) rotateJobHistory(d *museumData, now time.Time) error {
	if len(d.Jobs) < museumActiveHistoryLimit {
		return nil
	}
	for i, j := range d.Jobs {
		if museumTerminal(j, now) {
			if err := s.archiveJob(j); err != nil {
				return err
			}
			d.Jobs = append(d.Jobs[:i], d.Jobs[i+1:]...)
			return nil
		}
	}
	return errors.New("대기 또는 실행 중인 작업이 200건입니다. 사용하지 않는 작업을 보관하세요")
}

func (s *museumService) archivedJobs(before string, limit int) ([]museumJobAudit, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if before != "" && !museumAuditFilePattern.MatchString(before) {
		return nil, "", errors.New("감사 이력 페이지 위치가 올바르지 않습니다")
	}
	files, err := os.ReadDir(s.auditDirectory())
	if err != nil && !os.IsNotExist(err) {
		return nil, "", err
	}
	active := make(map[string]bool, len(s.data.Jobs))
	for _, j := range s.data.Jobs {
		active[j.ID] = true
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() > files[j].Name() })
	rows := []museumJobAudit{}
	cursor := ""
	for _, f := range files {
		name := f.Name()
		if !f.Type().IsRegular() || !museumAuditFilePattern.MatchString(name) || (before != "" && name >= before) {
			continue
		}
		id := name[21:53]
		if active[id] {
			continue
		}
		if len(rows) == limit {
			return rows, cursor, nil
		}
		data, err := museumReadRegular(filepath.Join(s.auditDirectory(), name))
		if err != nil {
			return nil, "", err
		}
		var row museumJobAudit
		if err := json.Unmarshal(data, &row); err != nil {
			return nil, "", err
		}
		rows = append(rows, row)
		cursor = name
	}
	return rows, "", nil
}

func (s *museumService) pruneJobArtifacts(now time.Time) error {
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return nil
	}
	root := filepath.Join(s.work, "jobs")
	for _, path := range []string{s.work, root} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Museum 작업 디렉터리가 올바르지 않습니다")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, file := range jobs {
		if !file.IsDir() || !museumJobIDPattern.MatchString(file.Name()) {
			continue
		}
		info, err := file.Info()
		if err != nil {
			return err
		}
		if now.Sub(info.ModTime()) < museumArtifactRetention {
			continue
		}
		if j := museumFindJob(&s.data, file.Name()); j != nil {
			if !museumTerminal(*j, now) || now.Sub(j.UpdatedAt) < museumArtifactRetention {
				continue
			}
		}
		if err := os.RemoveAll(filepath.Join(root, file.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (s *museumService) maintainHistory(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	retry := time.NewTicker(5 * time.Second)
	defer retry.Stop()
	for {
		if err := s.pruneJobArtifacts(time.Now()); err != nil {
			log.Printf("Museum 산출물 정리 실패: %v", err)
		}
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				wait = false
			case <-retry.C:
				s.retryCompletions()
			}
		}
	}
}
