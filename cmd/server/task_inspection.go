package main

import (
	"context"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"strings"
	"time"
)

func cpuReviewTask(t core.GeneratedTask, i core.Incident) bool {
	return !t.Executable && t.Engine == "shell" && i.Key == i.Host+"|monitoring" && t.Code == cpuReviewScript
}

func (s *runbookService) inspectionEligible(t core.GeneratedTask, i core.Incident) error {
	if t.Executable || i.Demo || strings.HasPrefix(i.Host, "demo-") || !s.execution {
		return errors.New("등록 노드의 읽기 전용 조사 작업과 서버 실행 설정이 필요합니다")
	}
	if !inspectUnitPattern.MatchString(i.Unit) && !s.extendedEnabled() {
		return errors.New("확장 장애 검사가 꺼져 있습니다")
	}
	address, _, targetErr := liveDemoTarget(s.store, s.credentials, i.Host)
	if targetErr != nil {
		return targetErr
	}
	if cpuReviewTask(t, i) {
		if t.Fingerprint != playbookFingerprint([]byte(cpuReviewScript), []byte(address)) {
			return errors.New("CPU 조사 작업의 노드 주소가 변경됐습니다. 조사안을 다시 생성하세요")
		}
		return nil
	}
	p, err := remediationFor(i, s)
	if err != nil {
		return err
	}
	code := p.Playbook
	if t.Engine == "shell" {
		code = p.ShellScript
	} else if t.Engine != "ansible" {
		return errors.New("조사는 Ansible·Shell 조사 코드에만 연결됩니다")
	}
	if code == "" || t.Code != code || t.Fingerprint != playbookFingerprint([]byte(code), []byte(i.ID)) {
		return errors.New("조사 대상·코드가 변경됐습니다. 대응안을 다시 생성하세요")
	}
	return nil
}
func (s *runbookService) registerTaskInspection(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/tasks/{task}/inspect", func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.findTask(r.PathValue("task"))
		if !ok {
			http.Error(w, "task not found", 404)
			return
		}
		i, ok := s.store.Get(t.IncidentID)
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		if err := s.inspectionEligible(t, i); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		select {
		case s.workflow <- struct{}{}:
			defer func() { <-s.workflow }()
		default:
			http.Error(w, "다른 작업 처리 중입니다", 409)
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 90*time.Second)
		defer cancel()
		address, cred, err := liveDemoTarget(s.store, s.credentials, i.Host)
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		release, err := s.store.AcquireNodeWork(ctx, i.Host, fmt.Sprintf("%s:%d", address, cred.port()), "task-inspection")
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		defer release()
		if err := s.inspectionEligible(t, i); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		s.store.SetTaskActivity(t.ID, "checking")
		defer s.store.SetTaskActivity(t.ID, "idle")
		s.taskEvent(t, "check", "저장된 조사안 대상에 SSH 읽기 전용 조사 실행 중")
		commands := extendedCommands(i)
		if cpuReviewTask(t, i) {
			commands = [][]string{{"sh", "-c", "'" + cpuReviewScript + "'"}}
		}
		if inspectUnitPattern.MatchString(i.Unit) {
			commands = [][]string{{"systemctl", "status", "--no-pager", i.Unit}, {"sudo", "-n", "journalctl", "-u", i.Unit, "-n", "50", "--no-pager"}}
		}
		var out strings.Builder
		exit := 0
		for _, args := range commands {
			data, e := s.remoteTask(ctx, t, args...)
			out.WriteString("$ " + strings.Join(args, " ") + "\n" + limitOutput(data, e) + "\n")
			if e != nil {
				exit = 1
			}
		}
		run, err := s.record(i, "inspect", "generated-"+t.Engine+"-"+t.Unit, t.Fingerprint, exit, out.String())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		s.taskEvent(t, "check", fmt.Sprintf("SSH 조사 종료 · 코드 %d · 조사 결과이며 복구 완료 판정이 아닙니다", exit))
		respond(w, 200, run)
	})
}
