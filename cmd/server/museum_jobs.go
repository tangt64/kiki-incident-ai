package main

import (
	"context"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var museumImage = regexp.MustCompile(`^(?:[A-Za-z0-9_./:-]+@)?sha256:[a-f0-9]{64}$`)

func museumFindJob(d *museumData, id string) *museumJob {
	for i := range d.Jobs {
		if d.Jobs[i].ID == id {
			return &d.Jobs[i]
		}
	}
	return nil
}

func (s *museumService) museumNodeWork(job museumJob, mode string) []core.NodeWorkRequest {
	if job.Snapshot.Asset.Engine == "opentofu" {
		workspace := job.Snapshot.Template.Workspace
		return []core.NodeWorkRequest{{Host: "Workspace " + workspace, Target: "museum-workspace:" + workspace, Kind: "museum-opentofu-" + mode, JobID: job.ID}}
	}
	requests := make([]core.NodeWorkRequest, 0, len(job.Snapshot.Targets))
	for _, n := range job.Snapshot.Targets {
		requests = append(requests, core.NodeWorkRequest{Host: n.Host, Target: fmt.Sprintf("%s:%d", n.Address, n.Port), Kind: "museum-" + mode, JobID: job.ID})
	}
	return requests
}

func (s *museumService) museumWaits() map[string][]string {
	waiting := map[string][]string{}
	for _, row := range s.store.NodeWorkStatus() {
		for _, waiter := range row.Waiters {
			if waiter.JobID != "" && strings.HasPrefix(waiter.Kind, "museum-") {
				waiting[waiter.JobID] = append(waiting[waiter.JobID], waiter.Host)
			}
		}
	}
	for _, hosts := range waiting {
		sort.Strings(hosts)
	}
	return waiting
}

func (s *museumService) reviewMuseumStage(d museumData, j museumJob, mode, fingerprint string) error {
	if err := s.checkAutoPolicy(j); err != nil {
		return err
	}
	snap, err := s.snapshot(d, j.TemplateID)
	if err != nil {
		return err
	}
	if snap.Fingerprint != j.Fingerprint || fingerprint != j.Fingerprint {
		return errors.New("코드·인벤토리·노드·SSH·변수가 변경됐습니다. 새 작업이 필요합니다")
	}
	if _, err := s.museumIncident(j.IncidentID, j.IncidentUnit, snap); err != nil {
		return err
	}
	if j.Snapshot.Asset.Engine == "opentofu" {
		if d.WorkspaceOwners[snap.Template.Workspace] != snap.Template.ID {
			return errors.New("OpenTofu Workspace 소유권을 확인할 수 없습니다. 템플릿을 다시 저장하세요")
		}
		if mode == "execute" {
			if j.PlanHash == "" || j.ApprovedPlanHash != j.PlanHash || j.PlanApprovedBy == "" || j.PlanApprovedAt == nil || time.Since(*j.PlanApprovedAt) > 15*time.Minute || !time.Now().Before(museumPlanDeadline(j)) {
				return errors.New("검토한 OpenTofu Plan의 15분 이내 관리자 적용 승인이 필요합니다")
			}
			return nil
		}
	}
	if j.ApprovedBy == "" || time.Since(j.ApprovedAt) > 15*time.Minute {
		return errors.New("15분 이내의 해당 작업 승인이 필요합니다")
	}
	return nil
}
func (s *museumService) registerJobs(mux *http.ServeMux) {
	const b = "/api/museum"
	mux.HandleFunc("GET "+b+"/history", func(w http.ResponseWriter, r *http.Request) {
		limit := 25
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 100 {
				http.Error(w, "조회 한도는 1~100건입니다", 400)
				return
			}
			limit = n
		}
		rows, next, err := s.archivedJobs(r.URL.Query().Get("before"), limit)
		if err != nil {
			museumError(w, err)
			return
		}
		respond(w, 200, map[string]any{"jobs": rows, "next_before": next})
	})
	mux.HandleFunc("DELETE "+b+"/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !museumAdmin(w, r) {
			return
		}
		e := s.edit(func(d *museumData) error {
			for i, j := range d.Jobs {
				if j.ID == r.PathValue("id") {
					if j.Status == "checking" || j.Status == "executing" {
						return errors.New("실행 중 작업은 먼저 중단 결과를 확인하세요")
					}
					if err := s.archiveJob(j); err != nil {
						return err
					}
					d.Jobs = append(d.Jobs[:i], d.Jobs[i+1:]...)
					return nil
				}
			}
			return errors.New("작업이 없습니다")
		})
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, map[string]string{"status": "removed", "note": "작업을 감사 이력으로 보관했습니다. State는 유지됩니다"})
	})

	mux.HandleFunc("POST "+b+"/templates/{id}/jobs", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Fingerprint string `json:"fingerprint"`
			IncidentID  string `json:"incident_id"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		var result museumJob
		e := s.edit(func(d *museumData) error {
			snap, e := s.snapshot(*d, r.PathValue("id"))
			if e != nil {
				return e
			}
			if snap.Fingerprint != in.Fingerprint {
				return errors.New("대상·자산·변수가 변경됐습니다. 미리보기를 다시 확인하세요")
			}
			incident, err := s.museumIncident(in.IncidentID, "", snap)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			if err := s.rotateJobHistory(d, now); err != nil {
				return err
			}
			result = museumJob{ID: museumID(), IncidentID: in.IncidentID, IncidentUnit: incident.Unit, TemplateID: snap.Template.ID, Fingerprint: snap.Fingerprint, Status: "pending_approval", Snapshot: snap, CreatedAt: now, UpdatedAt: now}
			d.Jobs = append(d.Jobs, result)
			return nil
		})
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 201, result)
	})
	mux.HandleFunc("GET "+b+"/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		j := museumFindJob(&s.data, r.PathValue("id"))
		if j == nil {
			http.Error(w, "작업이 없습니다", 404)
			return
		}
		copy := s.visibleJobLocked(*j)
		copy.PlanHash, copy.StateHash = "", ""
		if museumActor(r).Role == "viewer" {
			copy.Output = "조회자는 실행 로그를 볼 수 없습니다"
		}
		live, e := s.snapshot(s.data, j.TemplateID)
		stale := e != nil || live.Fingerprint != j.Fingerprint
		var deadline *time.Time
		if j.Snapshot.Asset.Engine == "opentofu" && j.PlanHash != "" {
			expires := museumPlanDeadline(*j)
			deadline = &expires
		}
		var verifiedAt *time.Time
		if recorded := s.recordedMuseumRecovery(copy); recorded != nil {
			verifiedAt = &recorded.At
		}
		respond(w, 200, map[string]any{"job": copy, "stale": stale, "execution_enabled": s.enabled, "plan_sha256": j.PlanHash, "plan_expires_at": deadline, "verified_at": verifiedAt, "waiting_targets": s.museumWaits()[j.ID]})
	})
	mux.HandleFunc("POST "+b+"/jobs/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if !museumAdmin(w, r) {
			return
		}
		var in struct {
			Fingerprint  string `json:"fingerprint"`
			Engineer     string `json:"engineer"`
			AutoContinue bool   `json:"auto_continue"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		e := s.edit(func(d *museumData) error {
			j := museumFindJob(d, r.PathValue("id"))
			if j == nil || j.Status != "pending_approval" {
				return errors.New("승인 대기 작업이 아닙니다")
			}
			snap, e := s.snapshot(*d, j.TemplateID)
			if e != nil {
				return e
			}
			if in.Fingerprint != j.Fingerprint || snap.Fingerprint != j.Fingerprint {
				return errors.New("승인 대상이 변경됐습니다. 새 작업이 필요합니다")
			}
			if _, err := s.museumIncident(j.IncidentID, j.IncidentUnit, snap); err != nil {
				return err
			}
			if in.AutoContinue {
				incident, ok := s.store.Get(j.IncidentID)
				if !ok || j.ProposedPolicy == "" || s.automation == nil || !s.enabled {
					return errors.New("자율 복구 대안만 연속 실행할 수 있습니다")
				}
				j.AutoContinue = true
				j.ApprovedEvidence = incident.LastSeen
				if err := s.checkAutoPolicy(*j); err != nil {
					return err
				}
			}
			j.Status = "approved"
			j.ApprovedBy = museumActor(r).ID
			j.ApprovedAt = time.Now().UTC()
			j.UpdatedAt = j.ApprovedAt
			return nil
		})
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, map[string]string{"status": "approved"})
	})
	mux.HandleFunc("POST "+b+"/jobs/{id}/approve-plan", func(w http.ResponseWriter, r *http.Request) {
		if !museumAdmin(w, r) {
			return
		}
		var in struct {
			Fingerprint string `json:"fingerprint"`
			PlanSHA256  string `json:"plan_sha256"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		err := s.edit(func(d *museumData) error {
			j := museumFindJob(d, r.PathValue("id"))
			if j == nil || j.Status != "checked" || j.Snapshot.Asset.Engine != "opentofu" || j.PlanHash == "" || j.PlanHash != in.PlanSHA256 || museumTerminal(*j, time.Now()) {
				return errors.New("검토할 최신 OpenTofu Plan을 다시 조회하세요")
			}
			snapshot, err := s.snapshot(*d, j.TemplateID)
			if err != nil {
				return err
			}
			if in.Fingerprint != j.Fingerprint || snapshot.Fingerprint != j.Fingerprint {
				return errors.New("작업 범위가 변경됐습니다. 새 작업이 필요합니다")
			}
			now := time.Now().UTC()
			if j.PlanGeneratedAt == nil {
				generated := j.UpdatedAt
				j.PlanGeneratedAt = &generated
			}
			j.ApprovedPlanHash = j.PlanHash
			j.PlanApprovedBy = museumActor(r).ID
			j.PlanApprovedAt = &now
			j.UpdatedAt = now
			return nil
		})
		if err != nil {
			museumError(w, err)
			return
		}
		respond(w, 200, map[string]string{"status": "plan_approved"})
	})
	for _, mode := range []string{"check", "execute"} {
		mux.HandleFunc("POST "+b+"/jobs/{id}/"+mode, func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Fingerprint string `json:"fingerprint"`
			}
			if !automationCodeDecode(w, r, &in) {
				return
			}
			result, e := s.startStage(r.PathValue("id"), mode, in.Fingerprint)
			if e != nil {
				museumError(w, e)
				return
			}
			respond(w, 202, result)
		})
	}
	mux.HandleFunc("POST "+b+"/jobs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		cancel := s.running[r.PathValue("id")]
		s.mu.Unlock()
		if cancel == nil {
			http.Error(w, "실행 중인 작업이 아닙니다", 409)
			return
		}
		cancel()
		respond(w, 202, map[string]string{"status": "cancel_requested", "note": "컨테이너 종료 및 원격 결과를 확인해야 합니다"})
	})
}
func (s *museumService) perform(ctx context.Context, cancel context.CancelFunc, job museumJob, mode string) {
	defer cancel()
	var output string
	var code int
	var changes []museumPlanChange
	release, err := s.store.AcquireNodeWorkGroup(ctx, s.museumNodeWork(job, mode))
	if err == nil {
		defer release()
		select {
		case s.busy <- struct{}{}:
			defer func() { <-s.busy }()
			s.mu.Lock()
			err = s.reviewMuseumStage(s.data, job, mode, job.Fingerprint)
			s.mu.Unlock()
		case <-ctx.Done():
			err = ctx.Err()
		}
	} else {
		err = fmt.Errorf("대상 작업 잠금 대기 중단: %w", err)
	}
	started := false
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && mode == "execute" && job.IncidentID != "" {
		err = s.prepareMuseumRecovery(ctx, &job)
	}
	if err == nil {
		err = s.checkAutoPolicy(job)
	}
	if err == nil {
		started = true
		if s.invoke != nil {
			output, code, changes, err = s.invoke(ctx, job, mode)
		} else {
			output, code, changes, err = s.runNative(ctx, &job, mode)
		}
	} else {
		code = -1
	}
	if err == nil && code == 0 && job.RecoveryBefore != nil {
		after, observationErr := s.readMuseumService(ctx, job)
		if observationErr == nil {
			job.RecoveryAfter = &after
		} else {
			output += "\n실행 직후 읽기 전용 상태 확인 실패: " + observationErr.Error()
		}
	}
	if err != nil {
		output += "\n" + err.Error()
	}
	output = s.redact(job, output)
	if len(output) > 65536 {
		output = output[len(output)-65536:]
	}
	status := "checked"
	if mode == "execute" {
		status = "succeeded"
	}
	if err != nil || code != 0 {
		status = "check_failed"
		if mode == "execute" {
			status = "failed"
		}
	}
	if ctx.Err() != nil {
		status = "interrupted"
		if started {
			output += "\n취소·시간초과입니다. 원격 변경 여부를 확인해야 하며 자동 재실행하지 않습니다."
		} else {
			output += "\n대기 또는 사전 확인 중 중단했습니다. 작업 명령은 시작되지 않았습니다."
		}
	}
	if mode == "check" && status != "checked" {
		changes = nil
		job.PlanHash, job.StateHash = "", ""
	}
	s.mu.Lock()
	delete(s.running, job.ID)
	s.mu.Unlock()
	s.finishJob(job, museumCompletion{
		Fingerprint: job.Fingerprint, Status: status, Output: output, ExitCode: code,
		PlanChanges: changes, PlanHash: job.PlanHash, StateHash: job.StateHash,
		FinishedAt: time.Now().UTC(), RecoveryAfter: job.RecoveryAfter,
	})
}
func (s *museumService) redact(job museumJob, value string) string {
	for _, n := range job.Snapshot.Targets {
		c := s.creds(n.Host)
		for _, secret := range []string{c.Password, c.SudoPassword} {
			if secret != "" {
				value = strings.ReplaceAll(value, secret, "[비밀값 가림]")
			}
		}
	}
	return value
}

func (s *museumService) startStage(id, mode, fingerprint string) (museumJob, error) {
	if !s.enabled || !museumImage.MatchString(s.image) {
		return museumJob{}, errors.New("Museum 실행 설정과 digest로 고정한 격리 워커 이미지가 필요합니다")
	}
	var result museumJob
	e := s.edit(func(d *museumData) error {
		j := museumFindJob(d, id)
		if j == nil {
			return errors.New("작업이 없습니다")
		}
		if err := s.reviewMuseumStage(*d, *j, mode, fingerprint); err != nil {
			return err
		}
		if mode == "check" {
			if j.Status != "approved" && j.Status != "check_failed" {
				return errors.New("점검할 수 있는 상태가 아닙니다")
			}
			j.Status = "checking"
		} else {
			if j.Status != "checked" {
				return errors.New("동일 작업의 실제 사전 점검이 필요합니다")
			}
			j.Status = "executing"
		}
		j.UpdatedAt = time.Now().UTC()
		result = *j
		return nil
	})
	if e != nil {
		return museumJob{}, e
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	s.mu.Lock()
	s.running[result.ID] = cancel
	s.mu.Unlock()
	go s.perform(ctx, cancel, result, mode)
	return result, nil
}
