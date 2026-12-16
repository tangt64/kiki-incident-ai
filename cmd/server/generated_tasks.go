package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type taskView struct {
	Inspectable bool   `json:"inspectable"`
	Kind        string `json:"kind"`
	Outcome     string `json:"outcome"`
	core.GeneratedTask
	Status         string            `json:"status"`
	IncidentStatus string            `json:"incident_status"`
	ApprovedBy     string            `json:"approved_by"`
	BlockReason    string            `json:"block_reason,omitempty"`
	Runs           []core.RunbookRun `json:"runs"`
}

func (s *runbookService) saveTask(incident core.Incident, plan incidentEnginePlan) (core.GeneratedTask, error) {
	return s.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: incident.ID, Engine: plan.Engine, Host: plan.Host, Unit: plan.Unit, Code: plan.Code, Fingerprint: plan.Fingerprint, Executable: plan.Executable, Reason: plan.Reason})
}

func (s *runbookService) taskView(task core.GeneratedTask) (v taskView) {
	defer func() { decorateTaskView(&v) }()
	v = taskView{GeneratedTask: task, Status: "pending", Runs: []core.RunbookRun{}}
	incident, ok := s.store.Get(task.IncidentID)
	if !ok {
		v.BlockReason = "원본 Incident를 찾을 수 없습니다"
		return v
	}
	v.IncidentStatus, v.ApprovedBy = incident.Status, incident.ApprovedBy
	v.Kind = "repair"
	if !task.Executable {
		v.Kind = "inspection"
	}
	if incident.Demo {
		v.Kind = "demo"
	}
	for _, run := range task.Runs {
		if (run.Runbook == "generated-"+task.Engine+"-"+task.Unit || task.Engine == "ansible" && run.Runbook == autoRepairRunbookID) && run.Fingerprint == task.Fingerprint {
			v.Runs = append(v.Runs, run)
			if run.Mode == "execute" || run.Mode == "inspect" && !task.Executable {
				v.Status = "failed"
				if run.ExitCode == 0 {
					v.Status = "completed"
				}
			}
		}
	}
	if v.Status == "completed" {
		return v
	}
	if v.Status == "failed" {
		v.BlockReason = "실행 실패 기록이 있습니다. 출력과 원격 상태를 확인하고 추가 장애 근거를 수집하세요"
		return v
	}
	if !task.Executable {
		if err := s.inspectionEligible(task, incident); err != nil {
			v.BlockReason = err.Error()
		} else {
			v.Inspectable = true
			v.BlockReason = "SSH 읽기 전용 조사 실행 가능 · 조사 결과를 기록하며 복구 완료로 처리하지 않습니다."
		}
		return v
	}
	p, err := s.incidentEnginePlan(incident, task.Engine)
	if err != nil {
		v.BlockReason = err.Error()
	} else if p.Fingerprint != task.Fingerprint || p.Code != task.Code {
		v.BlockReason = "노드 접속 정보 또는 대응안이 변경됐습니다. Incident에서 다시 생성하세요"
	} else if err := s.manualExecutionEligible(incident, p, "check"); err != nil {
		v.BlockReason = err.Error()
	} else {
		for _, run := range incident.RunbookRuns {
			if run.Mode == "execute" && (strings.HasPrefix(run.Runbook, "generated-") || run.Runbook == autoRepairRunbookID) {
				v.BlockReason = "이미 복구 실행을 시도한 Incident입니다. 실행 결과와 실제 상태를 확인하세요"
				break
			}
		}
	}
	return v
}

func (s *runbookService) registerGeneratedTasks(mux *http.ServeMux, root string) {
	s.registerTaskWorkflow(mux, root)
	s.registerTaskInspection(mux)
	mux.HandleFunc("GET /api/incidents/{id}/tasks", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, ok := s.store.Get(id); !ok {
			http.NotFound(w, r)
			return
		}
		respond(w, 200, s.store.IncidentTaskHistory(id))
	})
	mux.HandleFunc("POST /api/incidents/{id}/tasks", func(w http.ResponseWriter, r *http.Request) {
		incident, ok := s.store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		var input struct {
			Engine string `json:"engine"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Engine != "ansible" && input.Engine != "shell" && input.Engine != "opentofu" {
			http.Error(w, "invalid engine", 400)
			return
		}
		plan, err := s.incidentEnginePlan(incident, input.Engine)
		if err != nil {
			remediation, inspectErr := remediationFor(incident, s)
			if inspectErr != nil || remediation.Kind != "inspect-only" || input.Engine == "opentofu" {
				http.Error(w, err.Error(), 400)
				return
			}
			code := remediation.Playbook
			if input.Engine == "shell" {
				code = remediation.ShellScript
			}
			if code == "" {
				http.Error(w, "조사 코드가 없습니다", 400)
				return
			}
			plan = incidentEnginePlan{Engine: input.Engine, Host: incident.Host, Unit: incident.Unit, Code: code, Fingerprint: playbookFingerprint([]byte(code), []byte(incident.ID)), Reason: "읽기 전용 조사 코드입니다. 생성 작업의 SSH 조사 실행으로 상태·로그를 수집할 수 있습니다. 복구 변경은 수행하지 않습니다"}
		}
		task, err := s.saveTask(incident, plan)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 201, task)
	})
	mux.HandleFunc("GET /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("view") == "summary" {
			s.listTaskSummaries(w, r)
			return
		}
		result := []taskView{}
		for _, task := range s.store.GeneratedTasks() {
			result = append(result, s.taskView(task))
		}
		respond(w, 200, result)
	})
	for _, mode := range []string{"approve", "check", "execute"} {
		mux.HandleFunc("POST /api/tasks/{task}/"+mode, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
				http.Error(w, "administrator token required", 403)
				return
			}
			select {
			case s.workflow <- struct{}{}:
				defer func() { <-s.workflow }()
			default:
				http.Error(w, "다른 작업 처리 중입니다", 409)
				return
			}
			var selected *core.GeneratedTask
			for _, task := range s.store.GeneratedTasks() {
				if task.ID == r.PathValue("task") {
					copy := task
					selected = &copy
					break
				}
			}
			if selected == nil {
				http.Error(w, "task not found", 404)
				return
			}
			incident, ok := s.store.Get(selected.IncidentID)
			if !ok {
				http.Error(w, "incident not found", 404)
				return
			}
			var input struct {
				Engineer    string `json:"engineer"`
				Fingerprint string `json:"fingerprint"`
			}
			if !decode(w, r, &input) {
				return
			}
			p, err := s.incidentEnginePlan(incident, selected.Engine)
			if err != nil || !selected.Executable || input.Fingerprint != selected.Fingerprint || p.Fingerprint != selected.Fingerprint || p.Code != selected.Code {
				http.Error(w, "저장된 작업이 현재 대응안과 일치하지 않거나 실행할 수 없습니다. 다시 생성하세요", 409)
				return
			}
			if mode == "approve" {
				if err := s.manualExecutionEligible(incident, p, "check"); err != nil {
					http.Error(w, err.Error(), 409)
					return
				}
				if incident.Status != "approved" || incident.AutopilotApproved {
					if err := s.store.Approve(incident.ID, strings.TrimSpace(input.Engineer)); err != nil {
						http.Error(w, err.Error(), 409)
						return
					}
				}
				if err := s.taskEvent(*selected, "approve", "담당자 승인 기록 확인 완료"); err != nil {
					http.Error(w, err.Error(), 500)
					return
				}
				respond(w, 200, map[string]string{"status": "approved"})
				return
			}
			if err := s.taskEvent(*selected, mode, map[string]string{"check": "대상·코드·SSH 및 사전 점검 실행 중", "execute": "승인된 대응안을 원격 실행 중 · 엔진 출력 대기"}[mode]); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if err := s.store.SetTaskActivity(selected.ID, map[string]string{"check": "checking", "execute": "executing"}[mode]); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			interrupted := false
			defer func() {
				state := "idle"
				if interrupted {
					state = "interrupted"
					_ = s.taskEvent(*selected, "verify", "취소·시간초과 후 원격 상태 재확인 필요 · 원격 프로세스 종료 미확인")
				}
				_ = s.store.SetTaskActivity(selected.ID, state)
			}()
			// Accepted work survives a browser disconnect, within a fixed timeout.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
			defer cancel()
			run, err := s.executeIncidentEngine(ctx, incident, p, mode)
			interrupted = ctx.Err() != nil || strings.Contains(run.Output, "작업 취소/시간초과") || err != nil && (strings.Contains(err.Error(), "context canceled") || strings.Contains(err.Error(), "deadline exceeded"))
			if err != nil {
				_ = s.taskEvent(*selected, "blocked", err.Error())
				http.Error(w, err.Error(), 409)
				return
			}
			if err := s.taskEvent(*selected, mode, fmt.Sprintf("%s 종료 · 코드 %d", mode, run.ExitCode)); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if mode == "execute" && run.ExitCode == 0 {
				_ = s.store.SetTaskActivity(selected.ID, "verifying")
				latest, _ := s.findTask(selected.ID)
				_ = s.taskEvent(latest, "verify", "서비스 상태를 두 번 확인하고 최근 journal을 수집합니다")
				if _, err := s.verifyTask(ctx, latest); err != nil {
					_ = s.taskEvent(latest, "verify", "자동 복구 검증 미완료: "+err.Error())
				}
			}
			respond(w, 200, run)
		})
	}
}
