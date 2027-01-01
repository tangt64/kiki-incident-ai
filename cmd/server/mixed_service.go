package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var httpFault = regexp.MustCompile(`(?i)\b(?:https?(?:/[12](?:\.[01])?)?(?:[ :·=-]+(?:status(?: code)?|응답 코드))?|(?:GET|POST|HEAD|PUT|DELETE) +/\S* +returned)[ :·=-]+(?:연결 실패|응답 실패|connection refused|timeout|5[0-9]{2}\b)`)
var oomSignal = regexp.MustCompile(`(?i)\boom(?:[-_ ]?kill(?:ed|er)?)?\b`)
var containerMarker = regexp.MustCompile(`(?i)(?:\bcontainer|컨테이너)[ =:]+`)
var diskSignal = regexp.MustCompile(`(?i)(?:disk (?:usage|pressure)|디스크 사용률)\s+(\S+)`)
var localProbePath = regexp.MustCompile("^/[a-zA-Z0-9/_-]{0,119}$")

// Keep a single incident and independent obligations. A log cannot supply a probe URL.
func mixedService(i core.Incident) bool {
	if i.ArchivedServiceEvidence && inspectUnitPattern.MatchString(i.Unit) {
		return true
	}
	if !inspectUnitPattern.MatchString(i.Unit) || !runtimeFailureEvidence(i) {
		return false
	}
	if resources(i).any() {
		return true
	}
	for _, e := range i.Evidence {
		if httpFault.MatchString(e.Message) {
			return true
		}
	}
	return false
}
func (s *runbookService) mixedEndpoint(i core.Incident) string {
	if s == nil || s.operations == nil || i.Unit == "logrotate.service" || i.Demo || i.Environment == "validation" || i.SecurityRule != nil || i.ClusterProvider != "" || i.Resource != nil || core.UserChild(i) != "" || i.ArchivedEvidenceCount != 0 || len(i.ClusterEvidence) > 0 || core.IsLatency(i) || core.IsContainerTask(i) || restartBarrier(i) != "" {
		return ""
	}
	r := resources(i)
	if r.unknown || r.container && !containerUnit.MatchString(i.Unit) {
		return ""
	}
	for _, e := range i.Evidence {
		remaining := strings.ToLower(httpFault.ReplaceAllString(e.Message, ""))
		for _, v := range []string{"timeout", "connection refused", "연결 실패", "no space left"} {
			if strings.Contains(remaining, v) {
				return ""
			}
		}
	}
	o := s.operations
	o.mu.Lock()
	p := o.disk.Profiles[i.Host]
	o.mu.Unlock()
	if p.Service != i.Unit || p.HealthPort < 1 || p.HealthPort > 65535 || !localProbePath.MatchString(operationsHealthPath(p)) {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s", p.HealthPort, operationsHealthPath(p))
}

type causeProgress struct {
	Name   string `json:"name"`
	Owner  string `json:"owner"`
	Status string `json:"status"`
}
type causeTraceKey struct{}

func checksFor(i core.Incident) []causeProgress {
	if !mixedService(i) {
		return nil
	}
	r := resources(i)
	rows := []causeProgress{{"systemd", "조사", "대기"}, {"HTTP", "검증", "대기"}}
	if r.memory {
		rows = append(rows, causeProgress{"가용 메모리 ≥ 20%", "조사", "대기"})
	}
	if r.disk {
		rows = append(rows, causeProgress{"루트 디스크 < 85%", "조사", "대기"})
	}
	if r.container {
		rows = append(rows, causeProgress{"Podman", "실행", "대기"})
	}
	if r.unknown || i.ArchivedServiceEvidence {
		rows = append(rows, causeProgress{"추가 근거", "감사", "확인 필요"})
	}
	return rows
}
func markCheck(ctx context.Context, name, status string) {
	rows, _ := ctx.Value(causeTraceKey{}).([]causeProgress)
	for n := range rows {
		if strings.HasPrefix(rows[n].Name, name) {
			rows[n].Status = status
		}
	}
}

const mixedHold = "복합 장애 · 서비스·HTTP·해당 자원별 검증 필요 · 동일 서비스의 등록된 HTTP 검사 경로와 추가 원인 확인"

func (s *runbookService) mixedProof(ctx context.Context, i core.Incident, t core.GeneratedTask, read taskRead) (string, bool) {
	endpoint := s.mixedEndpoint(i)
	if endpoint == "" || t.Host != i.Host || t.Unit != i.Unit || t.IncidentID != i.ID {
		return mixedHold, false
	}
	markCheck(ctx, "systemd", "확인")
	for pass := 0; pass < 2; pass++ {
		if pass == 1 {
			select {
			case <-ctx.Done():
				return "HTTP 재검증 중단", false
			case <-time.After(time.Second):
			}
		}
		note := resources(i).probe(ctx, t, read, false)
		for _, pair := range [][2]string{{"가용", "메모리"}, {"루트", "디스크"}, {"Podman", "컨테이너"}} {
			status := "1차 확인"
			if pass == 1 {
				status = "확인"
			}
			if note != "" {
				status = "재검증 대기"
				if strings.Contains(note, pair[1]) {
					status = "확인 필요"
				}
			}
			markCheck(ctx, pair[0], status)
		}
		if note != "" {
			return note, false
		}
		out, err := read(ctx, t, "curl", "-q", "--noproxy", "'*'", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "3", endpoint)
		code := strings.TrimSpace(string(out))
		if err != nil || len(code) != 3 || code[0] != '2' || code[1] < '0' || code[1] > '9' || code[2] < '0' || code[2] > '9' {
			markCheck(ctx, "HTTP", "확인 필요")
			return "systemd 정상 · HTTP 2xx 확인 실패 · 복구 재실행 없이 재검증 대기", false
		}
		if pass == 0 {
			markCheck(ctx, "HTTP", "1차 확인")
		}
	}
	if ctx.Err() != nil || s.mixedEndpoint(i) != endpoint {
		return "HTTP 검사 대상 변경 · 재평가 필요", false
	}
	markCheck(ctx, "HTTP", "확인")
	return "복합 장애 · 동일 서비스 systemd 정상 및 등록 HTTP 경로 2xx 2회 확인 · " + resources(i).labels(), true
}

var containerUnit = regexp.MustCompile("^container-[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}[.]service$")
var ctrSignal = regexp.MustCompile("(?i)(?:container|컨테이너)[ =:]+([a-z0-9_-]+) (?:unhealthy|exited|stopped|중지|비정상)(?:$|[ ,·])")

type causeSet struct{ memory, disk, container, unknown bool }

func (r causeSet) any() bool { return r.memory || r.disk || r.container || r.unknown }
func containerName(unit string) string {
	return strings.TrimSuffix(strings.TrimPrefix(unit, "container-"), ".service")
}
func resources(i core.Incident) (r causeSet) {
	for _, e := range i.Evidence {
		v := strings.ToLower(e.Message)
		has := func(list ...string) bool {
			for _, w := range list {
				if strings.Contains(v, w) {
					return true
				}
			}
			return false
		}
		r.disk = r.disk || e.RootDiskPressure
		if e.MemoryPressure || has("memory pressure", "메모리 부족", "메모리 사용률", "low memory") {
			r.memory = true
		}
		if oomSignal.MatchString(v) || has("out of memory", "memory cgroup", "메모리 한도", "no space left", "inode") {
			r.unknown = true
		}
		if has("disk full", "no space left") {
			r.unknown = true
		}
		if has("disk usage", "디스크", "disk pressure") {
			paths := diskSignal.FindAllStringSubmatch(v, -1)
			if len(paths) == 0 {
				r.unknown = true
			}
			for _, path := range paths {
				if path[1] == "/" {
					r.disk = true
				} else {
					r.unknown = true
				}
			}
		}
		if markers := containerMarker.FindAllString(v, -1); len(markers) > 0 {
			matches := ctrSignal.FindAllStringSubmatch(e.Message, -1)
			if len(matches) != len(markers) {
				r.unknown = true
			}
			for _, m := range matches {
				r.container = true
				if m[1] != containerName(i.Unit) {
					r.unknown = true
				}
			}
		}
	}
	return
}
func (r causeSet) labels() string {
	var checks []string
	if r.memory {
		checks = append(checks, "메모리 가용 20% 이상")
	}
	if r.disk {
		checks = append(checks, "루트 디스크 사용 85% 미만")
	}
	if r.container {
		checks = append(checks, "Podman 실행 및 healthy")
	}
	if r.unknown {
		checks = append(checks, "대상 불명확 · 자동 처리 보류")
	}
	if len(checks) == 0 {
		return "서비스 기능 검사"
	}
	return strings.Join(checks, " · ")
}
func (r causeSet) probe(ctx context.Context, t core.GeneratedTask, read taskRead, pre bool) string {
	if r.unknown {
		return mixedHold
	}
	var holds []string
	if r.memory {
		b, err := read(ctx, t, "cat", "/proc/meminfo")
		var total, avail int64
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) != 3 || f[2] != "kB" {
				continue
			}
			n, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				total = n
			case "MemAvailable:":
				avail = n
			}
		}
		if err != nil || total <= 0 || avail > total || float64(avail)/float64(total) < .2 {
			holds = append(holds, "메모리 가용량 부족 또는 미확인")
		}
	}
	if r.disk {
		b, err := read(ctx, t, "df", "-P", "/")
		f := strings.Fields(string(b))
		ok := false
		if n := len(f); n > 2 && f[n-1] == "/" && strings.HasSuffix(f[n-2], "%") {
			x, e := strconv.Atoi(strings.TrimSuffix(f[n-2], "%"))
			ok = e == nil && x >= 0 && x < 85
		}
		if err != nil || !ok {
			holds = append(holds, "루트 디스크 사용률 초과 또는 미확인")
		}
	}
	if r.container {
		if !containerUnit.MatchString(t.Unit) {
			return mixedHold
		}
		owner, err := read(ctx, t, "systemctl", "show", "--property=User", "--value", t.Unit)
		if err != nil {
			return "컨테이너 실행 계정 미확인"
		}
		user := strings.TrimSpace(string(owner))
		args := []string{"podman", "container", "inspect", "--format", "'{{.Name}} {{.State.Status}} {{.State.Health.Status}}'", containerName(t.Unit)}
		if user == "" || user == "root" || user == "0" {
			args = append([]string{"sudo", "-n"}, args...)
		} else {
			who, err := read(ctx, t, "id", "-un")
			if err != nil || strings.TrimSpace(string(who)) != user {
				return "컨테이너 계정과 SSH 계정 불일치"
			}
		}
		b, err := read(ctx, t, args...)
		f := strings.Fields(string(b))
		if err != nil || len(f) != 3 || f[0] != containerName(t.Unit) || !(pre && f[1] == "exited" || !pre && f[1] == "running" && f[2] == "healthy") {
			holds = append(holds, "컨테이너 상태 불일치 또는 헬스체크 미확인")
		}
	}
	return strings.Join(holds, " · ")
}
