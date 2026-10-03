package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"
)

// Demo execution is explicitly authorized separately from production repair policies.
// Only the hard-coded transient training unit is created or cleared.
type chaosDemo struct {
	mu         sync.Mutex
	Running    bool   `json:"running"`
	Stopping   bool   `json:"stopping"`
	Stage      string `json:"stage"`
	Host       string `json:"host"`
	IncidentID string `json:"incident_id"`
	Completed  int    `json:"completed"`
	Limit      int    `json:"limit"`
	Error      string `json:"error,omitempty"`
	runner     *runbookService
	activities *agentActivityRegistry
	remote     liveDemoRemote
}

func (d *chaosDemo) status() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return map[string]any{"running": d.Running, "stopping": d.Stopping, "stage": d.Stage, "host": d.Host, "incident_id": d.IncidentID, "completed": d.Completed, "limit": d.Limit, "error": d.Error, "unit": liveDemoUnit}
}
func (d *chaosDemo) stage(role, host, id, stage string) {
	d.mu.Lock()
	d.Stage = stage
	d.Host = host
	d.IncidentID = id
	d.mu.Unlock()
	d.runner.store.AddAgentMessage(core.AgentMessage{Role: role, Host: host, IncidentID: id, RoundID: "chaos-" + id, Source: "execution", Text: stage})
}
func (d *chaosDemo) cycle(ctx context.Context, host, owner string) error {
	address, cred, err := liveDemoTarget(d.runner.store, d.runner.credentials, host)
	if err != nil {
		return err
	}
	d.stage("chaos", host, "", "카오스 에이전트 → 시험 노드 · 전용 transient 장애 생성")
	finish := d.activities.begin("chaos", "execution", "실습 전용 서비스 장애 생성", d.activities.targets([]string{host}))
	var incident core.Incident
	err = func() error {
		select {
		case d.runner.busy <- struct{}{}:
			defer func() { <-d.runner.busy }()
		case <-ctx.Done():
			return ctx.Err()
		}
		release, e := d.runner.store.AcquireNodeWork(ctx, host, fmt.Sprintf("%s:%d", address, cred.port()), "chaos-demo")
		if e != nil {
			return e
		}
		defer release()
		incident, e = createLiveDemoFault(ctx, d.runner.store, d.runner.credentials, host, d.remote)
		return e
	}()
	finish(err)
	if err != nil {
		return err
	}
	id := incident.ID
	d.stage("observer", host, id, "SSH 실제 failed 확인 · 시험 장애 감지·분석")
	if _, err = d.runner.store.Diagnose(id); err != nil {
		return err
	}
	if err = d.runner.store.Approve(id, owner); err != nil {
		return err
	}
	incident, _ = d.runner.store.Get(id)
	plan, err := remediationFor(incident, d.runner)
	if err != nil {
		return err
	}
	if plan.Kind != "training-reset-failed" {
		return errors.New("실습 전용 복구안이 아닙니다")
	}
	inventory, err := d.runner.inventoryFor(incident)
	if err != nil {
		return err
	}
	fp := playbookFingerprint([]byte(plan.Playbook), inventory)
	task, err := d.runner.store.SaveGeneratedTask(core.GeneratedTask{IncidentID: id, Host: host, Unit: liveDemoUnit, Engine: "ansible", Code: plan.Playbook, Fingerprint: fp, Executable: true, Reason: "관리자가 시작한 실제 반복 시연 · 전용 장애 정리"})
	if err != nil {
		return err
	}
	eligibility := func(i core.Incident) error {
		if !isLiveDemoTrainingIncident(i) {
			return errors.New("실습 대상 불일치")
		}
		_, _, e := liveDemoTarget(d.runner.store, d.runner.credentials, i.Host)
		return e
	}
	d.stage("auditor", host, id, "감사: 시연 시작 승인·전용 유닛·대상·런북 지문 점검")
	for _, mode := range []string{"check", "execute"} {
		incident, _ = d.runner.store.Get(id)
		d.stage("autopilot", host, id, map[string]string{"check": "시연 오토파일럿 · 생성된 Ansible 사전 점검", "execute": "시연 오토파일럿 · 0% 목표로 자동 운행중 · 전용 시험 장애 정리"}[mode])
		end := d.activities.begin("autopilot", "execution", "실습 복구 · "+mode, d.activities.targets([]string{host}))
		run, e := d.runner.runWithPlaybookPolicy(ctx, incident, mode, []byte(plan.Playbook), "generated-ansible-"+liveDemoUnit, fp, eligibility)
		if e == nil && run.ExitCode != 0 {
			e = fmt.Errorf("시연 %s 실패 · 종료 코드 %d", mode, run.ExitCode)
		}
		end(e)
		if e != nil {
			return e
		}
	}
	d.stage("auditor", host, id, "복구 결과 검증 · SSH 실제 상태 두 번 확인·journal 수집")
	task, _ = d.runner.store.GeneratedTask(task.ID)
	verification, err := d.runner.verifyTask(ctx, task)
	if err != nil {
		return err
	}
	if !verification.Recovered {
		return errors.New("실제 시험 장애 복구 확인 실패")
	}
	d.stage("autopilot", host, id, "시험 장애 복구 확인 완료 · 다음 무작위 대상 준비")
	return nil
}
func (d *chaosDemo) loop(hosts []string, limit int, owner string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	defer func() { d.mu.Lock(); d.Running = false; d.mu.Unlock() }()
	for n := 0; n < limit; n++ {
		d.mu.Lock()
		stop := d.Stopping
		d.mu.Unlock()
		if stop {
			return
		}
		host := hosts[rand.IntN(len(hosts))]
		if err := d.cycle(ctx, host, owner); err != nil {
			d.mu.Lock()
			d.Error = err.Error()
			d.Stage = "시연 중단 · 장애 및 실행 기록 확인"
			d.mu.Unlock()
			d.stage("auditor", host, "", "시연 실패 · "+err.Error())
			return
		}
		d.mu.Lock()
		d.Completed++
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	d.mu.Lock()
	d.Stage = "시연 완료 · 모든 회차 복구 검증 통과"
	d.mu.Unlock()
}
func registerChaosDemo(mux *http.ServeMux, runner *runbookService, activities *agentActivityRegistry, root string) {
	d := &chaosDemo{runner: runner, activities: activities, Stage: "대기 · 실제 시연은 관리자 시작 필요"}
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/demo/chaos", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, d.status()) })
	mux.HandleFunc("POST /api/demo/chaos/start", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var body struct {
			Hosts    []string `json:"hosts"`
			Cycles   int      `json:"cycles"`
			Approved bool     `json:"approved"`
		}
		if !decode(w, r, &body) {
			return
		}
		if !body.Approved || len(body.Hosts) == 0 || len(body.Hosts) > 5 || body.Cycles < 1 || body.Cycles > 10 || !runner.execution {
			http.Error(w, "시험 노드·1~10회·실제 장애/복구 동의 및 서버 실행 설정이 필요합니다", 400)
			return
		}
		for _, host := range body.Hosts {
			if _, _, err := liveDemoTarget(runner.store, runner.credentials, host); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		owner := actor.Label
		if owner == "" {
			owner = "administrator"
		}
		d.mu.Lock()
		if d.Running {
			d.mu.Unlock()
			http.Error(w, "시연이 이미 실행 중입니다", 409)
			return
		}
		d.Running = true
		d.Stopping = false
		d.Completed = 0
		d.Limit = body.Cycles
		d.Error = ""
		d.Stage = "시연 시작 승인 · 시험 노드 선택"
		d.mu.Unlock()
		runner.store.AddAgentMessage(core.AgentMessage{Role: "auditor", Source: "policy", Text: fmt.Sprintf("실제 카오스 시연 승인 · %s · 대상 %v · %d회 · 전용 유닛 %s", owner, body.Hosts, body.Cycles, liveDemoUnit)})
		go d.loop(body.Hosts, body.Cycles, owner)
		respond(w, 202, d.status())
	})
	mux.HandleFunc("POST /api/demo/chaos/stop", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		d.mu.Lock()
		d.Stopping = true
		d.mu.Unlock()
		respond(w, 200, d.status())
	})
}
