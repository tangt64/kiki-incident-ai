package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

type fleetProfile struct {
	HealthPath  string `json:"health_path,omitempty"`
	HealthPort  int    `json:"health_port,omitempty"`
	Environment string `json:"environment"`
	Role        string `json:"role"`
	Service     string `json:"service"`
}
type recoverySample struct {
	At             time.Time          `json:"at"`
	State          string             `json:"state"`
	Error          string             `json:"error,omitempty"`
	Metrics        map[string]float64 `json:"metrics,omitempty"`
	MetricsFresh   bool               `json:"metrics_fresh"`
	MetricsAt      time.Time          `json:"metrics_at"`
	RequestSuccess *bool              `json:"request_success"`
	Limit          string             `json:"limit"`
}
type recoveryRecord struct {
	ExecutedAt  *time.Time       `json:"executed_at,omitempty"`
	ExitCode    *int             `json:"exit_code,omitempty"`
	IncidentID  string           `json:"incident_id"`
	TaskID      string           `json:"task_id,omitempty"`
	Host        string           `json:"host"`
	Unit        string           `json:"unit"`
	Address     string           `json:"address"`
	Before      recoverySample   `json:"before"`
	After       *recoverySample  `json:"after,omitempty"`
	Observation string           `json:"observation"`
	Due         time.Time        `json:"due"`
	Checks      int              `json:"checks"`
	Samples     []recoverySample `json:"samples,omitempty"`
}
type operationsDisk struct {
	Profiles   map[string]fleetProfile   `json:"profiles"`
	Recoveries map[string]recoveryRecord `json:"recoveries"`
}
type operationsService struct {
	mu       sync.Mutex
	path     string
	disk     operationsDisk
	runbooks *runbookService
}

func openOperations(path string, s *runbookService) (*operationsService, error) {
	o := &operationsService{path: path, runbooks: s, disk: operationsDisk{Profiles: map[string]fleetProfile{}, Recoveries: map[string]recoveryRecord{}}}
	b, e := os.ReadFile(path)
	if e == nil {
		e = json.Unmarshal(b, &o.disk)
	}
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	if o.disk.Profiles == nil {
		o.disk.Profiles = map[string]fleetProfile{}
	}
	if o.disk.Recoveries == nil {
		o.disk.Recoveries = map[string]recoveryRecord{}
	}
	return o, nil
}
func (o *operationsService) saveLocked() error {
	o.trimLocked()
	b, e := json.Marshal(o.disk)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(o.path), 0700); e != nil {
		return e
	}
	if e = os.WriteFile(o.path+".tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename(o.path+".tmp", o.path)
}
func (o *operationsService) address(host string) string {
	for _, n := range o.runbooks.store.Nodes() {
		if n.Registered && n.Host == host {
			return n.Address
		}
	}
	return ""
}
func (o *operationsService) sample(ctx context.Context, t core.GeneratedTask) recoverySample {
	return o.sampleWith(ctx, t, o.runbooks.remoteTask)
}

func (o *operationsService) sampleWith(ctx context.Context, t core.GeneratedTask, read taskRead) recoverySample {
	v := recoverySample{At: time.Now().UTC(), Limit: "애플리케이션 요청 성공률은 별도 수집되지 않았습니다. 지표는 표기 시각의 마지막 수집값입니다."}
	if !inspectUnitPattern.MatchString(t.Unit) && containerID(t.Unit) == "" {
		v.Error = "이 대상의 서비스 상태 검증은 지원하지 않습니다"
		return v
	}
	args := []string{"systemctl", "show", "--property=ActiveState", "--value", t.Unit}
	if id := containerID(t.Unit); id != "" {
		args = []string{"sudo", "-n", "podman", "inspect", "--format", "'{{.State.Status}}'", id}
	}
	b, e := read(ctx, t, args...)
	v.State = checkedUnitState(ctx, t, read, strings.TrimSpace(string(b)))
	if e != nil {
		v.Error = e.Error()
	}
	for _, i := range o.runbooks.store.Inspections(t.Host, 1) {
		v.MetricsAt = i.At
		v.Metrics = i.Metrics
	}
	o.mu.Lock()
	profile := o.disk.Profiles[t.Host]
	o.mu.Unlock()
	if profile.HealthPort > 0 {
		output, err := read(ctx, t, "curl", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "3", fmt.Sprintf("http://127.0.0.1:%d%s", profile.HealthPort, operationsHealthPath(profile)))
		code, _ := strconv.Atoi(strings.TrimSpace(string(output)))
		success := err == nil && code >= 200 && code < 400
		v.RequestSuccess = &success
		v.Limit = "등록된 로컬 HTTP 경로 단일 요청 검사이며 전체 요청 성공률을 뜻하지 않습니다. 지표는 별도 수집 시각 기준입니다."
	}
	v.MetricsFresh = !v.MetricsAt.IsZero() && time.Since(v.MetricsAt) < 3*time.Minute
	return v
}
func (o *operationsService) baseline(ctx context.Context, i core.Incident) error {
	o.mu.Lock()
	_, exists := o.disk.Recoveries[i.ID]
	o.mu.Unlock()
	if exists {
		return nil
	}
	v := recoveryRecord{IncidentID: i.ID, Host: i.Host, Unit: i.Unit, Address: o.address(i.Host), Observation: "실행 전", Before: o.sample(ctx, core.GeneratedTask{Host: i.Host, Unit: i.Unit})}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.disk.Recoveries[i.ID]; ok {
		return nil
	}
	o.disk.Recoveries[i.ID] = v
	if e := o.saveLocked(); e != nil {
		delete(o.disk.Recoveries, i.ID)
		return e
	}
	return nil
}
func (o *operationsService) verified(ctx context.Context, t core.GeneratedTask, v core.TaskVerification, samples ...recoverySample) error {
	var after recoverySample
	if len(samples) > 0 {
		after = samples[0]
	} else {
		after = o.sample(ctx, t)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	r, existed := o.disk.Recoveries[t.IncidentID]
	old := r
	if r.IncidentID == "" {
		r = recoveryRecord{IncidentID: t.IncidentID, Host: t.Host, Unit: t.Unit, Address: o.address(t.Host), Before: recoverySample{Limit: "배포 이전 실행으로 실행 전 측정값 없음"}}
	}
	r.TaskID = t.ID
	r.After = &after
	r.Observation = "복구 미확인"
	if v.Recovered && healthyRecoverySample(t, after) {
		r.Observation = "재발 관찰 중"
		r.Due = time.Now().UTC().Add(time.Minute)
		r.Checks = 0
		r.Samples = nil
	}
	o.disk.Recoveries[t.IncidentID] = r
	if e := o.saveLocked(); e != nil {
		if existed {
			o.disk.Recoveries[t.IncidentID] = old
		} else {
			delete(o.disk.Recoveries, t.IncidentID)
		}
		return e
	}
	return nil
}
func (o *operationsService) observe(ctx context.Context) {
	o.mu.Lock()
	var pending []recoveryRecord
	for _, r := range o.disk.Recoveries {
		if r.Observation == "재발 관찰 중" && !r.Due.After(time.Now()) {
			pending = append(pending, r)
		}
	}
	o.mu.Unlock()
	sort.Slice(pending, func(i, j int) bool { return pending[i].Due.Before(pending[j].Due) })
	if len(pending) > 2 {
		pending = pending[:2]
	}
	for _, r := range pending {
		if ctx.Err() != nil {
			return
		}
		t, ok := o.runbooks.findTask(r.TaskID)
		if !ok {
			continue
		}
		v := recoverySample{At: time.Now().UTC(), Error: "등록 노드 주소 변경 또는 삭제 · 재발 검증 중단"}
		if o.address(r.Host) == r.Address && r.Address != "" {
			release, e := o.runbooks.store.AcquireNodeWork(ctx, r.Host, o.target(r.Host), "recovery-observation")
			if e != nil {
				return
			}
			v = o.sample(ctx, t)
			release()
		}
		state := v.State
		if state == "running" {
			state = "active"
		}
		outcome := "재발 관찰 중"
		if v.Error != "" {
			outcome = "재발 확인 불가"
		} else if !recoveredTaskState(t, state) || v.RequestSuccess != nil && !*v.RequestSuccess {
			outcome = "재발 감지"
		} else if r.Checks+1 >= 3 {
			outcome = "3회 재발 관찰 통과"
		}
		o.mu.Lock()
		current := o.disk.Recoveries[r.IncidentID]
		old := current
		current.Checks++
		current.Samples = append(current.Samples, v)
		current.Observation = outcome
		current.Due = time.Now().UTC().Add(time.Minute)
		o.disk.Recoveries[r.IncidentID] = current
		e := o.saveLocked()
		if e != nil {
			o.disk.Recoveries[r.IncidentID] = old
			log.Printf("recovery observation save failed: %v", e)
		}
		o.mu.Unlock()
		if e == nil {
			_ = o.runbooks.taskEvent(t, "verify", outcome+" · "+state+" · "+v.Error)
			if outcome == "재발 감지" {
				_, _ = o.runbooks.store.FollowUp(r.IncidentID, t.ID, []core.Evidence{{Time: v.At, Source: "ssh-recurrence", Message: r.Unit + ": 복구 후 재발 확인 · " + state}})
			}
		}
	}
}
func (o *operationsService) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/operations", func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		records := []recoveryRecord{}
		for _, v := range o.disk.Recoveries {
			records = append(records, v)
		}
		sort.Slice(records, func(i, j int) bool { return records[i].Before.At.After(records[j].Before.At) })
		if len(records) > 50 {
			records = records[:50]
		}
		respond(w, 200, map[string]any{"profiles": o.disk.Profiles, "recoveries": records})
	})
	mux.HandleFunc("PUT /api/nodes/{host}/profile", func(w http.ResponseWriter, r *http.Request) {
		if operationsPrincipal(r).Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		host := r.PathValue("host")
		if o.address(host) == "" {
			http.Error(w, "등록 노드가 필요합니다", 404)
			return
		}
		var p fleetProfile
		if !decode(w, r, &p) {
			return
		}
		if p.HealthPath != "" && !regexp.MustCompile(`^/[a-zA-Z0-9/_-]{0,119}$`).MatchString(p.HealthPath) {
			http.Error(w, "HTTP 검사 경로는 /로 시작하는 120자 이내 경로입니다", 400)
			return
		}
		if p.HealthPort < 0 || p.HealthPort > 65535 {
			http.Error(w, "HTTP 검사 포트는 0~65535 입니다", 400)
			return
		}
		for _, v := range []string{p.Environment, p.Role, p.Service} {
			if len([]rune(v)) > 60 || strings.ContainsAny(v, "\r\n") {
				http.Error(w, "그룹 이름은 한 줄 60자 이내입니다", 400)
				return
			}
		}
		o.mu.Lock()
		old := o.disk.Profiles[host]
		o.disk.Profiles[host] = p
		e := o.saveLocked()
		if e != nil {
			o.disk.Profiles[host] = old
		}
		o.mu.Unlock()
		if e != nil {
			http.Error(w, "그룹 저장 실패", 500)
			return
		}
		respond(w, 200, p)
	})
	mux.HandleFunc("POST /api/tasks/{task}/reconcile", func(w http.ResponseWriter, r *http.Request) {
		if operationsPrincipal(r).Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		t, ok := o.runbooks.findTask(r.PathValue("task"))
		if !ok {
			http.Error(w, "task not found", 404)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		release, e := o.runbooks.store.AcquireNodeWork(ctx, t.Host, o.target(t.Host), "reconcile")
		if e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		defer release()
		v := o.sample(ctx, t)
		if e = o.runbooks.taskEvent(t, "verify", "재시작·취소 후 원격 상태 확인: "+v.State+" · "+v.Error+". 원격 실행 프로세스 종료·명령 성공 여부는 미확인, 자동 재실행하지 않습니다."); e != nil {
			http.Error(w, "확인 기록 저장 실패", 500)
			return
		}
		respond(w, 200, v)
	})
	go func() {
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for range tick.C {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			o.observe(ctx)
			cancel()
		}
	}()
}
func operationsPrincipal(r *http.Request) issuedToken {
	p, _ := r.Context().Value(principalKey{}).(issuedToken)
	return p
}

func (o *operationsService) target(host string) string {
	port := 22
	if o.runbooks.credentials != nil {
		port = o.runbooks.credentials.get(host).port()
	}
	return fmt.Sprintf("%s:%d", o.address(host), port)
}
func (o *operationsService) trimLocked() {
	if len(o.disk.Recoveries) <= 1000 {
		return
	}
	rows := []recoveryRecord{}
	for _, v := range o.disk.Recoveries {
		if v.Observation != "재발 관찰 중" {
			rows = append(rows, v)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Before.At.Before(rows[j].Before.At) })
	for _, v := range rows {
		if len(o.disk.Recoveries) <= 1000 {
			break
		}
		delete(o.disk.Recoveries, v.IncidentID)
	}
}

func (o *operationsService) finished(i core.Incident, run core.RunbookRun) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	r, ok := o.disk.Recoveries[i.ID]
	if !ok {
		return nil
	}
	old := r
	r.ExecutedAt = &run.At
	r.ExitCode = &run.ExitCode
	r.Observation = "명령 실행 완료 · 복구 검증 대기"
	if run.ExitCode != 0 {
		r.Observation = "명령 실행 실패 · 원격 상태 확인 필요"
	}
	o.disk.Recoveries[i.ID] = r
	if e := o.saveLocked(); e != nil {
		o.disk.Recoveries[i.ID] = old
		return e
	}
	return nil
}

func operationsHealthPath(p fleetProfile) string {
	if p.HealthPath == "" {
		return "/"
	}
	return p.HealthPath
}
func healthyRecoverySample(t core.GeneratedTask, v recoverySample) bool {
	state := v.State
	if state == "running" {
		state = "active"
	}
	return v.Error == "" && recoveredTaskState(t, state) && (v.RequestSuccess == nil || *v.RequestSuccess)
}
