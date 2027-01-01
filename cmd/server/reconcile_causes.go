package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"os"
	"sort"
	"strings"
	"time"
)

//go:embed cause_probe.py
var causeProbeBody string

//go:embed journal_window.py
var journalWindow string

//go:embed host_probe.py
var hostProbe string

//go:embed user_probe.py
var userProbe string

//go:embed manager_probe.py
var managerProbe string

//go:embed follow_probe.py
var followProbeBody string

var causeProbe = journalWindow + "\n" + hostProbe + "\n" + managerProbe + "\n" + followProbeBody + "\n" + userProbe + "\n" + causeProbeBody

type hostSample struct {
	Resume                         int64
	Follow                         map[string]string
	Generation, Session            string
	RetiredApps                    map[string][3]int64
	Invocation, Routes, Retired    string
	Migrations                     map[string]int64
	Backup                         int64
	Timers                         map[string]int64
	UserBus, Exits                 bool
	Minute, Frontend               string
	At, RCU, Timer, CPUTime, Steal int64
	CPU                            int
	Clock, Released                bool
	Web                            string
}

type causeSample struct {
	History                  map[string]hostSample
	MountImage               string
	MountSince, MountLatest  int64
	UID                      int
	Boot                     string
	Scopes                   []string
	Latest, Sent             int64
	Rings, Fresh, Bus, Quiet bool
}

func assessHistory(i core.Incident, h *core.HostHistory, rows []core.CauseReview, a, b causeSample) {
	if h == nil || a.Boot == "" || a.Boot != b.Boot || a.UID <= 0 || a.UID != b.UID {
		return
	}
	x, y := a.History[i.ID], b.History[i.ID]
	if x.At <= 0 || y.At-x.At < 4 || time.Now().Unix() < y.At || time.Now().Unix()-x.At > 55 {
		return
	}
	for k, r := range rows {
		if r.Last.IsZero() || x.At-r.Last.Unix() < 900 {
			continue
		}
		ok, note := false, ""
		switch r.Kind {
		case core.UserBusHistory, core.UserPipeHistory, core.UserExitHistory, core.MinuteHistory, core.WorkerHistory:
			if h.User != i.Unit || i.Unit != fmt.Sprintf("user@%d.service", a.UID) || !a.Bus || !b.Bus {
				continue
			}
			switch r.Kind {
			case core.UserBusHistory:
				ok = x.UserBus && y.UserBus && x.At-r.Last.Unix() >= 3600
				note = "사용자 D-Bus의 잘못된 헤더 연결 종료 · 버스 직접 응답과 1시간 미재발 확인"
			case core.UserPipeHistory:
				ok = len(h.Pipe) == r.Count && fullContainer.MatchString(x.Web) && x.Web == y.Web
				note = "웹 보조 타이머 원본 시각 일치 · 전체 목록 조회·기본 검사 정상, 출력 오류 미재발"
			case core.UserExitHistory:
				ok = len(h.Exits) == r.Count && x.Exits && y.Exits
				note = "같은 ID의 일회성 작업 종료 시 memory.events 조회 경합 · 정상 종료·제거와 후속 성공 확인"
			case core.MinuteHistory:
				ok = fullContainer.MatchString(h.Minute) && x.Minute == h.Minute && x.Minute == y.Minute
				note = "같은 실습 웹 인스턴스와 공개 경로 7개에서 HTML 응답 재확인"
			case core.WorkerHistory:
				ok = fullContainer.MatchString(x.Frontend) && x.Frontend == y.Frontend
				note = "웹 작업자 시작·정상 종료 알림 · 현재 운영 웹 상태와 공개 응답 확인, 요청 오류는 별도 검토"
			}
		case core.RCUHistory:
			ok = x.At-r.Last.Unix() >= 86400 && x.Clock && y.Clock && h.CPU >= 0 && h.CPU == x.CPU && x.CPU == y.CPU && x.RCU > 0 && x.Timer > 0 && y.RCU > x.RCU && y.Timer > x.Timer && x.CPUTime > 0 && y.CPUTime > x.CPUTime && y.Steal >= x.Steal && (y.Steal-x.Steal)*10 < y.CPUTime-x.CPUTime
			note = fmt.Sprintf("CPU %d idle 중 RCU 지연 · 동일 CPU의 RCU·타이머 진행, 낮은 steal 및 24시간 미재발 확인", h.CPU)
		case core.ClockHistory:
			ok = x.At-r.Last.Unix() >= 86400 && x.Clock && y.Clock
			note = "가상 시계·타이머 경고 · kvm-clock 사용, 시간 동기화 및 24시간 미재발 확인"
		case core.ReleaseHistory:
			ok = len(h.Release) == r.Count && x.Released && y.Released && a.Bus && b.Bus
			note = "세션 반환 거부와 동일 시각의 D-Bus 거절·세션 종료 대조 · 로그인 관리자와 후속 세션 정상, 30분 미재발"
		case core.PipeHistory:
			ok = len(h.Pipe) == r.Count && fullContainer.MatchString(x.Web) && x.Web == y.Web && a.Bus && b.Bus
			note = "목록 출력 중 소비자 조기 종료 · 전체 목록 조회, 기본 웹 검사와 보조 타이머 중복 방지, 5분 미재발 확인"
		default:
			if h.Scoped && r.Domain != "" {
				ok, note = assessUserDomain(r, h, x, y)
			}
		}
		if ok {
			rows[k].Verified = true
			rows[k].Note = note
		}
	}
}

func assessCauses(i core.Incident, rows []core.CauseReview, a, b causeSample) {
	if a.Boot == "" || a.Boot != b.Boot || a.UID <= 0 || a.UID != b.UID {
		return
	}
	id := containerID(i.Unit)
	has := func(v []string) bool {
		for _, x := range v {
			if x == id {
				return true
			}
		}
		return false
	}
	loki := id != "" && has(a.Scopes) && has(b.Scopes) && a.Fresh && b.Fresh && a.Sent > 0 && b.Sent > a.Sent && a.Latest > 0 && b.Latest > a.Latest
	bus := a.Bus && b.Bus && i.Unit == fmt.Sprintf("user@%d.service", a.UID)
	for j, r := range rows {
		if r.Last.IsZero() || time.Since(r.Last) < 15*time.Minute {
			continue
		}
		switch r.Kind {
		case core.CgroupMountCause:
			if i.Unit == "" && i.Environment == "" && strings.HasPrefix(i.Key, i.Host+"|ssh-journal:") &&
				fullContainer.MatchString(a.MountImage) && a.MountImage == b.MountImage &&
				a.MountSince > r.Last.Unix() && b.MountSince > r.Last.Unix() &&
				a.MountLatest-a.MountSince >= 110 && b.MountLatest-b.MountSince >= 110 &&
				b.MountLatest >= a.MountLatest && time.Since(time.Unix(b.MountLatest, 0)) >= 0 && time.Since(time.Unix(a.MountLatest, 0)) < 3*time.Minute {
				rows[j].Verified = true
				rows[j].Note = "해당 원인 자동 종결 · SELinux Enforcing, 커널 기록 및 동일 CLI 이미지의 두 주기 정상 종료를 두 번 확인 · 다른 원인은 별도 검토"
			}
		case "Loki 정보 로그", "Loki 전송 실패", "Loki 조회 취소":
			rows[j].Verified = loki
		case "Loki 링 오류":
			rows[j].Verified = loki && a.Rings && b.Rings
		case "사용자 D-Bus 연결 종료":
			rows[j].Verified = bus && a.Quiet && b.Quiet
		}
	}
}

func (c *conversationCoordinator) reviewCauses(ctx context.Context, p automationConfig, n core.NodeStatus, list []core.Incident, mode string) {
	items := map[string]core.Incident{}
	checkLoki := false
	checkMount := false
	history := map[string]*core.HostHistory{}
	rows := map[string][]core.CauseReview{}
	// Keep the oldest pending reviews first. Defer overflow without recording a check.
	list = append([]core.Incident(nil), list...)
	sort.SliceStable(list, func(j, k int) bool { return list[j].CauseCheckedAt.Before(list[k].CauseCheckedAt) })
	for _, i := range list {
		if i.NodeID != n.NodeID || i.Host != n.Host || i.Status != "open" && i.Status != "analyzed" || i.Demo || i.Resource != nil || i.SecurityRule != nil || i.ClusterProvider != "" || len(i.RunbookRuns) > 0 || p.allows(i, time.Now()) != nil || len(i.CauseChecks) > 0 && time.Since(i.CauseCheckedAt) < 5*time.Minute {
			continue
		}
		scope, _ := core.IncidentScopeForNode(i, n, time.Now())
		if scope == "history" || mode == "review" && scope != "review" {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		parts, h, err := c.store.ReviewEvidence(i)
		if err != nil || len(parts) == 0 {
			continue
		}
		rows[i.ID] = parts
		if code := backupChild(i, n.Address); code != "" {
			h = &core.HostHistory{User: i.Unit, Scoped: true, CPU: -1, Source: "ssh-journal:" + n.Address, Services: []string{code}}
			if code == "resume" {
				h.ResumeAt = i.LastSeen.Unix()
			}
		}
		if h != nil && h.User != "" && (h.Source != "ssh-journal:"+n.Address || i.Host != "www.terminal-lab.kr" || len(h.Pipe) > 64) {
			h = nil
		}
		// Over-budget exit checks must not suppress the other independent domains.
		if h != nil && len(h.Exits) > 12 {
			h.Exits = nil
		}
		if h != nil && h.SessionApp != "" {
			for _, v := range strings.Split(os.Getenv("INCIDENT_VALIDATION_PODS"), ",") {
				host, pod, ok := strings.Cut(v, "=")
				if ok && host == n.Host && fullContainer.MatchString(pod) {
					h.ValidationPod = pod
					break
				}
			}
			if h.ValidationPod == "" {
				h = nil
			}
		}
		if h != nil && (h.Scoped || i.Key == i.Host+"|ssh-journal:"+n.Address || h.User == i.Unit && i.Unit != "") && historyAllowed(i, h, p) {
			if !addHistory(history, i.ID, h) {
				continue
			}
		} else if h != nil && h.Follow != nil && !historyAllowed(i, h, p) {
			for j := range parts {
				parts[j].Note = "실행 정책의 제외 서비스와 연관되어 자동 종결 보류 · " + parts[j].Note
			}
		}
		for _, part := range parts {
			if part.Kind == core.CgroupMountCause && i.Environment == "" {
				unit := i
				unit.Unit = "terminal-lab-osc.service"
				checkMount = checkMount || p.allows(unit, time.Now()) == nil
			}
		}
		if containerID(i.Unit) != "" {
			for _, part := range parts {
				if strings.HasPrefix(part.Kind, "Loki ") {
					checkLoki = true
				}
			}
		}
		items[i.ID] = i
		if len(items) >= 48 {
			break
		}
	}
	if len(items) == 0 {
		return
	}
	if mode == "all" {
		c.reconcilePortalQueue(ctx, n, p, items, history)
	}
	start := time.Now().UTC()
	sub, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	var samples [2]causeSample
	for k := range samples {
		if k == 1 {
			select {
			case <-time.After(4 * time.Second):
			case <-sub.Done():
				return
			}
		}
		addr, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
		if err != nil || addr != n.Address {
			return
		}
		args := []string{"python3", "-I", "-"}
		if !checkLoki {
			args = append(args, "skip-loki")
		}
		if checkMount {
			args = append(args, "check-mount")
		}
		if len(history) > 0 {
			data, err := json.Marshal(history)
			if err != nil || len(data) > historyLimit {
				return
			}
			args = append(args, "host="+base64.StdEncoding.EncodeToString(data))
		}
		cmd := obsSSHCommand(sub, observabilityBundle{Address: addr, credential: cred}, args...)
		cmd.Stdin = strings.NewReader(causeProbe)
		data, err := cmd.Output()
		if err != nil || json.Unmarshal(data, &samples[k]) != nil {
			return
		}
	}
	current := c.automation.get()
	if sub.Err() != nil || !current.Enabled || current.Paused || !current.NonSystemd || current.Mode != "autonomous" || !current.policyAuthorized() || current.PolicyVersion != p.PolicyVersion {
		return
	}
	proofs := map[string]core.ManagerProof{}
	jobs := map[string]core.Incident{}
	notes := map[string]string{}
	for id, i := range items {
		if current.allows(i, time.Now()) != nil {
			delete(items, id)
			continue
		}
		assessCauses(i, rows[id], samples[0], samples[1])
		if h := history[id]; h != nil && historyAllowed(i, h, current) {
			assessHistory(i, h, rows[id], samples[0], samples[1])
			if proof, ok := managerProof(i, h, samples[0], samples[1], start); ok {
				if code := backupChild(i, n.Address); code != "" {
					if backupChecked(code, i.LastSeen, samples[0].History[id], samples[1].History[id]) {
						jobs[id] = i
						notes[id] = backupNotes[code]
						delete(items, id)
					}
				} else {
					proofs[id] = proof
				}
			}
		}
	}
	if len(jobs) > 0 {
		if err := c.store.CloseObserved(n, jobs, notes, start); err != nil {
			return
		}
	}
	if err := c.store.SaveCauseChecksWithManager(n, items, rows, start, proofs); err != nil {
		return
	}
}

const historyLimit = 12288

func addHistory(history map[string]*core.HostHistory, id string, h *core.HostHistory) bool {
	if len(history) >= 3 {
		return false
	}
	history[id] = h
	if b, err := json.Marshal(history); err != nil || len(b) > historyLimit {
		delete(history, id)
		return false
	}
	return true
}

func historyAllowed(i core.Incident, h *core.HostHistory, p automationConfig) bool {
	var units []string
	if h.ResumeAt > 0 {
		units = append(units, core.UserChild(i))
	}
	for _, code := range h.Services {
		for unit, name := range backupChildren {
			if code == name {
				units = append(units, unit)
			}
		}
	}
	if h.User != "" {
		if h.Follow != nil {
			units = append(units, followServices(h.Follow.Code)...)
		}
		units = append(units, h.User)
		units = append(units, "dbus-broker.service", "terminal-lab-web", "terminal-lab-minute", "tlab-minute-missions.service", "terminal-lab-osc.service")
	}
	if len(h.Release) > 0 {
		units = append(units, "dbus-broker.service", "systemd-logind.service")
	}
	if len(h.Pipe) > 0 {
		units = append(units, "tlcs-portal-web-health.service", "terminal-lab-web")
	}
	for _, u := range units {
		i.Unit = u
		if p.allows(i, time.Now()) != nil {
			return false
		}
	}
	return true
}
