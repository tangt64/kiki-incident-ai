package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

func (s *runbookService) findTask(id string) (core.GeneratedTask, bool) {
	return s.store.GeneratedTask(id)
}
func (s *runbookService) taskEvent(t core.GeneratedTask, phase, text string) error {
	if err := s.store.UpdateTask(t.ID, core.TaskEvent{Phase: phase, Message: text}, nil); err != nil {
		return err
	}
	_, err := s.store.AddAgentMessage(core.AgentMessage{RoundID: t.ID, IncidentID: t.IncidentID, Host: t.Host, Role: map[string]string{"approve": "auditor", "blocked": "auditor", "check": "observer", "execute": "executor", "verify": "auditor"}[phase], Source: "execution", Text: text})
	return err
}
func (s *runbookService) remoteTask(ctx context.Context, t core.GeneratedTask, args ...string) ([]byte, error) {
	address, credential, err := liveDemoTarget(s.store, s.credentials, t.Host)
	if err != nil {
		return nil, err
	}
	if err := s.store.CheckNodeWorkTarget(ctx, fmt.Sprintf("%s:%d", address, credential.port())); err != nil {
		return nil, err
	}
	remote := s.taskRemote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return remote(ctx, address, credential, args...)
}
func recoveredTaskState(t core.GeneratedTask, state string) bool {
	if t.Unit == liveDemoUnit {
		return state == "inactive" || state == "unknown" || state == "active"
	}
	return state == "active" || state == "oneshot-success"
}

// inactive 단독으로는 정상 복귀로 간주하지 않는다.
func checkedUnitState(ctx context.Context, t core.GeneratedTask, read taskRead, state string) string {
	if state != "inactive" || t.Unit == liveDemoUnit || !inspectUnitPattern.MatchString(t.Unit) {
		return state
	}
	data, err := read(ctx, t, "systemctl", "show", t.Unit, "--property=LoadState,ActiveState,Type,Result,ExecMainStatus,ExecMainStartTimestampMonotonic", "--no-pager")
	if err != nil {
		return state
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = strings.TrimSpace(v)
		}
	}
	if values["LoadState"] == "loaded" && values["Type"] == "oneshot" && values["ActiveState"] == "inactive" && values["Result"] == "success" && values["ExecMainStatus"] == "0" && values["ExecMainStartTimestampMonotonic"] != "" && values["ExecMainStartTimestampMonotonic"] != "0" {
		return "oneshot-success"
	}
	return state
}
func (s *runbookService) verifyTask(ctx context.Context, t core.GeneratedTask) (core.TaskVerification, error) {
	incident, ok := s.store.Get(t.IncidentID)
	if !ok {
		return core.TaskVerification{}, errors.New("incident not found")
	}
	if core.UserChild(incident) != "" {
		return core.TaskVerification{}, errors.New(restartBarrier(incident))
	}
	v := core.TaskVerification{At: time.Now().UTC()}
	if incident.Demo || (!inspectUnitPattern.MatchString(t.Unit) && containerID(t.Unit) == "") {
		return v, errors.New("등록 노드의 systemd 서비스만 검증합니다")
	}
	success := false
	for _, r := range t.Runs {
		if r.Mode == "execute" && r.ExitCode == 0 {
			success = true
		}
	}
	if !success {
		return v, errors.New("성공한 실행 기록이 필요합니다")
	}
	if incident.Status == "resolved" {
		v.State = "verified"
		v.Recovered = true
		v.Details = "이미 복구 검증이 완료된 Incident입니다"
		return v, nil
	}
	v, operationSample, err := s.observeTaskRecovery(ctx, t, s.remoteTask)
	if v.Recovered {
		if isLiveDemoTrainingIncident(incident) {
			err = s.store.VerifyLiveDemo(incident.ID, v.State)
		} else {
			details := fmt.Sprintf("%s · %s 실행 성공 · SSH 상태 2회 및 journal 조회 확인 · %s", t.Unit, t.Engine, v.State)
			if mixedService(incident) {
				details += " · 등록 HTTP 경로 2xx 2회 검증 · " + resources(incident).labels()
			}
			err = s.store.VerifyServiceSnapshot(incident, v.State, details)
		}
		if err == nil {
			err = s.store.ResolveTaskParents(t.ID)
		}
		if err != nil {
			v.Recovered = false
			v.Details = "복구 기록 저장 실패: " + err.Error() + "\n" + v.Details
		}
	}
	if e := s.store.UpdateTask(t.ID, core.TaskEvent{Phase: "verify", Message: fmt.Sprintf("복구 검증 %t · %s", v.Recovered, v.State)}, &v); e != nil {
		return v, e
	}
	if operationSample != nil {
		if e := s.operations.verified(ctx, t, v, *operationSample); e != nil {
			return v, e
		}
	}
	return v, err
}

type taskRead func(context.Context, core.GeneratedTask, ...string) ([]byte, error)

// observeTaskRecovery shares read-only verification with Museum executions.
func (s *runbookService) observeTaskRecovery(ctx context.Context, t core.GeneratedTask, read taskRead) (core.TaskVerification, *recoverySample, error) {
	v := core.TaskVerification{At: time.Now().UTC()}
	readState := func() (string, error) {
		args := []string{"systemctl", "show", "--property=ActiveState", "--value", t.Unit}
		if t.Unit == liveDemoUnit {
			args = []string{"systemctl", "is-failed", t.Unit}
		}
		if id := containerID(t.Unit); id != "" {
			args = []string{"sudo", "-n", "podman", "inspect", "--format", "'{{.State.Status}}'", id}
		}
		output, err := read(ctx, t, args...)
		state := strings.TrimSpace(string(output))
		// Cleared transient units disappear. is-failed returns nonzero for inactive/unknown.
		if t.Unit == liveDemoUnit && recoveredTaskState(t, state) {
			err = nil
		}
		if containerID(t.Unit) != "" && state == "running" {
			state = "active"
		}
		if err != nil {
			return state, err
		}
		if state == "" {
			return state, errors.New("빈 서비스 상태")
		}
		return checkedUnitState(ctx, t, read, state), nil
	}
	state, err := readState()
	v.State = state
	if err == nil && recoveredTaskState(t, state) {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(time.Second):
			state, err = readState()
			v.State = state
		}
	}
	logArgs := []string{"sudo", "-n", "journalctl", "-u", t.Unit, "-n", "20", "--no-pager"}
	if id := containerID(t.Unit); id != "" {
		logArgs = []string{"sudo", "-n", "podman", "logs", "--tail", "20", id}
	}
	journal, journalErr := read(ctx, t, logArgs...)
	v.Details = fmt.Sprintf("SSH 상태 재확인: %s\n최근 journal (과거 오류가 포함될 수 있습니다):\n%s", v.State, limitOutput(journal, journalErr))
	for _, check := range s.store.Inspections(t.Host, 1) {
		v.Details += fmt.Sprintf("\n최근 지표 근거 (%s · 현재 상태 검증과 별도): %v", check.At.Format(time.RFC3339), check.Metrics)
	}
	v.Recovered = err == nil && journalErr == nil && recoveredTaskState(t, v.State)
	if err != nil {
		v.Details = "SSH 상태 검증 실패: " + err.Error() + "\n" + v.Details
	}
	if journalErr != nil {
		v.Details = "journal 수집 실패 · 복구 검증 보류\n" + v.Details
	}
	var operationSample *recoverySample
	if s.operations != nil {
		sample := s.operations.sampleWith(ctx, t, read)
		operationSample = &sample
		if !healthyRecoverySample(t, sample) {
			v.Recovered = false
			v.Details += "\n서비스 또는 로컬 HTTP 요청 추가 검증 실패 · 장애 완료 보류"
		}
	}
	if current, ok := s.store.Get(t.IncidentID); ok && mixedService(current) {
		if !v.Recovered || v.State != "active" {
			v.Recovered = false
			v.Details += "\n" + mixedHold
			return v, operationSample, err
		}
		note, passed := s.mixedProof(ctx, current, t, read)
		v.Recovered = v.Recovered && passed
		v.Details += "\n" + note
	}
	v.At = time.Now().UTC()
	return v, operationSample, err
}
func (s *runbookService) registerTaskWorkflow(mux *http.ServeMux, root string) {
	s.workflow = make(chan struct{}, 1)
	mux.HandleFunc("GET /api/tasks/{task}", func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.findTask(r.PathValue("task"))
		if !ok {
			http.Error(w, "task not found", 404)
			return
		}
		messages := append([]core.AgentMessage{}, t.Messages...)
		incident, _ := s.store.Get(t.IncidentID)
		view := s.taskView(t)
		if r.URL.Query().Get("view") == "summary" {
			view.Code = ""
			view.Messages = nil
			view.Runs = append([]core.RunbookRun(nil), view.Runs...)
			for i := range view.Runs {
				view.Runs[i].Output = ""
			}
			messages = lastTaskMessages(messages, 8)
		}
		respond(w, 200, map[string]any{"task": view, "incident": summarizeIncident(incident), "messages": messages})
	})
	for _, action := range []string{"verify", "retry"} {
		mux.HandleFunc("POST /api/tasks/{task}/"+action, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
				http.Error(w, "administrator token required", 403)
				return
			}
			t, ok := s.findTask(r.PathValue("task"))
			if !ok {
				http.Error(w, "task not found", 404)
				return
			}
			select {
			case s.workflow <- struct{}{}:
				defer func() { <-s.workflow }()
			default:
				http.Error(w, "다른 작업 처리 중입니다", 409)
				return
			}
			if action == "verify" {
				v, err := s.verifyTask(r.Context(), t)
				if err != nil {
					http.Error(w, err.Error(), 409)
					return
				}
				respond(w, 200, v)
				return
			}
			view := s.taskView(t)
			if view.Status != "failed" && (t.Verification == nil || t.Verification.Recovered) {
				http.Error(w, "실행 실패 또는 복구 미확인 작업만 재진단합니다", 409)
				return
			}

			for _, existing := range s.store.GeneratedTasks() {
				if existing.ParentTaskID == t.ID {
					respond(w, 200, existing)
					return
				}
			}
			output, err := s.remoteTask(r.Context(), t, "systemctl", "show", "--property=ActiveState", "--value", t.Unit)
			if err != nil {
				http.Error(w, "SSH 상태 재수집 실패: "+err.Error(), 502)
				return
			}
			state := strings.TrimSpace(string(output))
			if state != "failed" {
				http.Error(w, "서비스가 failed 상태가 아닙니다: "+state+". 원격 상태를 확인하세요", 409)
				return
			}
			journal, err := s.remoteTask(r.Context(), t, "sudo", "-n", "journalctl", "-u", t.Unit, "-n", "30", "--no-pager")
			if err != nil {
				http.Error(w, "journal 재수집 실패", 502)
				return
			}
			evidence := []core.Evidence{{Time: time.Now().UTC(), Source: "ssh-retry", Message: t.Unit + ": failed 상태를 SSH로 재확인했습니다"}, {Time: time.Now().UTC(), Source: "ssh-retry", Message: limitOutput(journal, nil)}}
			if t.Unit == liveDemoUnit {
				evidence[0].Source = "demo-live"
			}
			next, err := s.store.FollowUp(t.IncidentID, t.ID, evidence)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			next, err = s.store.Diagnose(next.ID)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if s.taskDiagnose != nil {
				ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
				previous, _ := s.store.Get(t.IncidentID)
				analysisIncident := next
				analysisIncident.Evidence = append([]core.Evidence{}, next.Evidence...)
				for _, run := range t.Runs {
					if run.Mode == "execute" && run.ExitCode != 0 {
						analysisIncident.Evidence = append(analysisIncident.Evidence, core.Evidence{Time: run.At, Source: "execution-failure", Message: run.Output})
					}
				}
				diagnosis, llmErr := s.taskDiagnose(ctx, analysisIncident, previous)
				cancel()
				if llmErr == nil {
					next, err = s.store.SetDiagnosis(next.ID, diagnosis)
					if err != nil {
						http.Error(w, err.Error(), 500)
						return
					}
				}
			}
			plan, err := s.incidentEnginePlan(next, t.Engine)
			if err != nil {
				http.Error(w, "재진단 완료 · 추가 수동 조치가 필요합니다: "+err.Error(), 409)
				return
			}
			task, err := s.saveTask(next, plan)
			if err == nil {
				err = s.store.LinkTaskParent(task.ID, t.ID)
			}
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if err = s.taskEvent(task, "check", "이전 실행 실패 후 SSH 상태·journal을 재수집했습니다. 새 작업의 코드·근거를 검토하고 다시 승인하세요."); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			respond(w, 201, task)
		})
	}
}
