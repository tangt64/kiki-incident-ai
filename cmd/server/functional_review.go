package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"regexp"
	"strings"
	"time"
)

var dumpUnit = regexp.MustCompile(`^systemd-coredump@[0-9]+-[0-9]+-[0-9]+[.]service$`)
var userUnit = regexp.MustCompile(`^user@[0-9]+[.]service$`)

var pastDisconnect = regexp.MustCompile(`^(Flow [0-9]+ \(TCP connection\): shutdown\(\) failed|: Transport endpoint is not connected)` + "$")
var pastReset = regexp.MustCompile(`^[0-9:. -]+UTC \[[0-9]+\] LOG: +could not receive data from client: Connection reset by peer` + "$")
var userActivity = regexp.MustCompile("^(\\[perf\\] slow-api \\{|\\}|(dbPool|ms|instance|requestId|role|path|method): [^\\r\\n]*|status: [23][0-9]{2},?|[0-9:. -]+UTC \\[[0-9]+\\] LOG: +checkpoint (complete|starting): .*|\\[WARNING\\] +\\([0-9]+\\) : Server [^ ]+ is UP, reason: Layer7 check passed, code: 200, .*)$")

func proofGoal(i core.Incident) string {
	if core.UserChild(i) != "" || i.Demo || i.SecurityRule != nil || i.ClusterProvider != "" {
		return ""
	}
	switch {
	case dumpUnit.MatchString(i.Unit):
		return "후속 덤프 저장 확인 · 실패 유닛 없음"
	case userUnit.MatchString(i.Unit):
		return "사용자 서비스 실패 0건 · 최근 15분 서비스 오류 없음 · 성공 지연 별도"
	case i.Unit == "podman-restart.service":
		return "모니터링 컨테이너 4종 응답 정상"
	case i.Unit == "rsyslog.service":
		return "로컬 로그 전달 확인 · 24시간 경고 없음"
	}
	return ""
}

func proofCovers(i core.Incident) bool {
	if len(i.Evidence) == 0 || proofGoal(i) == "" || i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives) > 0 || len(i.ClusterEvidence) > 0 {
		return false
	}
	for _, e := range i.Evidence {
		m := strings.TrimSpace(e.Message)
		switch {
		case dumpUnit.MatchString(i.Unit):
			if !(e.Source == "systemd" && strings.HasPrefix(m, "실패한 서비스: "+i.Unit+" ") || e.Source == "autopilot-ssh" && strings.Contains(m, "서비스 failed 상태")) {
				return false
			}
		case i.Unit == "podman-restart.service":
			if !core.RoutineMonitorLog(e.Source, m, e.Severity) {
				return false
			}
		case i.Unit == "rsyslog.service":
			if !strings.HasPrefix(m, "message too long (") || time.Since(i.LastSeen) < 24*time.Hour {
				return false
			}
		default:
			if (i.TaskRefs[e.EventID] != "" || proxyKey(e) != "") && time.Since(i.LastSeen) >= 15*time.Minute {
				continue
			}
			if strings.HasPrefix(e.Source, "ssh-journal:") && e.Severity == "warning" && e.Process == "pasta" && pastDisconnect.MatchString(m) && time.Since(i.LastSeen) >= 15*time.Minute && !e.Time.IsZero() && time.Since(e.Time) >= 30*time.Minute {
				continue
			}
			if strings.HasPrefix(e.Source, "ssh-journal:") && e.Severity == "error" && time.Since(i.LastSeen) >= 15*time.Minute && (userActivity.MatchString(m) || (e.Process == "conmon" && core.MonitorSuccess(m)) ||
				(time.Since(e.Time) >= 30*time.Minute && !e.Time.IsZero() && ((e.Process == "pasta" && pastDisconnect.MatchString(m)) || (e.Process == "conmon" && pastReset.MatchString(m))))) {
				continue
			}
			if !strings.HasPrefix(m, "실패한 서비스: "+i.Unit+" ") || e.Source != "systemd" {
				return false
			}
		}
	}
	return true
}

func (c *conversationCoordinator) verifyFunction(ctx context.Context, i core.Incident, n core.NodeStatus, b *discoveryBatch) string {
	f := b.facts[i.ID]
	if f == nil || f.Proof == "" || b.captured.Before(i.LastSeen) || time.Since(b.captured) > time.Minute {
		return "최신 기능 검사 대기"
	}
	view := i
	if f.validation != nil {
		var err error
		view, err = c.store.SplitValidation(i, *f.validation)
		if err != nil {
			return "검증 환경 분리 확인 필요"
		}
	}
	if userUnit.MatchString(i.Unit) && f.Proof != proofGoal(i) {
		slow, deferCount := 0, 0
		for _, e := range i.Evidence {
			if strings.HasPrefix(e.Message, "[perf] slow-api") {
				slow++
			}
			if strings.HasPrefix(e.Message, "[migration] observation deferred") {
				deferCount++
			}
		}
		for _, r := range i.CauseChecks {
			if r.Domain == "migration" && r.Verified && r.ClosedAt != nil && r.Count >= deferCount && r.Count > 0 {
				return fmt.Sprintf("%s · 느린 API %d건 · 과거 마이그레이션 관측 지연 %d건 종결", f.Proof, slow, r.Count)
			}
		}
		return fmt.Sprintf("%s · 느린 API %d건 · 마이그레이션 관측 지연 %d건", f.Proof, slow, deferCount)
	}
	if f.Proof != proofGoal(i) {
		return f.Proof
	}
	if !proofCovers(view) {
		return f.Proof + " · 해당 기능 외 별도 장애 근거 확인 필요"
	}
	if c.automation == nil {
		return "정책 확인 필요"
	}
	allowed := func() bool {
		p := c.automation.get()
		return p.Enabled && !p.Paused && p.Mode == "autonomous" && p.NonSystemd && p.policyAuthorized() && p.allows(i, time.Now()) == nil
	}
	if !allowed() {
		return "정책 확인 필요"
	}
	if hasProxy(i) && !c.proxyProof(ctx, n, i) {
		return "프록시 경로와 서버 상태 재확인 필요"
	}
	select {
	case <-ctx.Done():
		return "검사 중단"
	case <-time.After(time.Second):
	}
	next := &discoveryBatch{groups: map[string][]core.Incident{i.Host: {i}}, seen: map[string]bool{}, facts: map[string]*targetFacts{}}
	next.discover(ctx, c, n, i, c.automation.get())
	second := next.facts[i.ID]
	if second == nil || second.Proof != f.Proof || second.Boot <= 0 || second.Boot != f.Boot || !next.captured.After(b.captured) || time.Since(b.captured) > time.Minute {
		return "독립 기능 검사 불일치 또는 응답 없음"
	}
	if hasProxy(i) && !c.proxyProof(ctx, n, i) {
		return "프록시 재검증 불일치"
	}
	latest, ok := c.store.Get(i.ID)
	verified := latest
	if f.validation != nil {
		if second.validation == nil || second.validation.Pod != f.validation.Pod {
			return "검증 환경 변경"
		}
		var err error
		verified, err = c.store.SplitValidation(latest, *second.validation)
		if err != nil || len(verified.Evidence) != len(view.Evidence) {
			return "환경별 근거 변경"
		}
	}
	if !ok || latest.NodeID != i.NodeID || !latest.LastSeen.Equal(i.LastSeen) || len(latest.RunbookRuns) != len(i.RunbookRuns) || len(latest.Evidence) != len(i.Evidence) || hasProxy(latest) != hasProxy(i) || !proofCovers(verified) || ctx.Err() != nil || !allowed() {
		return "정책 또는 근거 변경"
	}
	state := "active"
	note := "기능 확인 2회 · " + f.Proof
	if len(view.Evidence) < len(i.Evidence) {
		note += fmt.Sprintf(" · 검증 환경 %d건 별도 추적", len(i.Evidence)-len(view.Evidence))
	}
	if dumpUnit.MatchString(i.Unit) {
		state = "inactive"
		note += " · 덤프 수집 경로만 확인, 원본 프로세스 복구 미판정"
	}
	if hasProxy(i) {
		note += " · 양쪽 HAProxy 경로·대상 UP 재확인(외부 목적지 응답은 별도)"
	}
	if len(i.TaskRefs) > 0 {
		checked := map[string]bool{}
		for _, id := range latest.TaskRefs {
			if checked[id] {
				continue
			}
			task, exists := c.store.Get(id)
			if !exists || !core.IsContainerTask(task) || task.NodeID != latest.NodeID || task.Host != latest.Host {
				return "분리된 컨테이너 작업 확인 필요"
			}
			checked[id] = true
			note += " · 별도 작업 추적 " + id
		}
	}
	if userUnit.MatchString(i.Unit) {
		note += " · 사용자 관리자 범위만 확인, 과거 연결 종료 및 지연 이력 보존"
	}
	if i.Unit == "rsyslog.service" {
		note += " · 과거 잘림 및 외부 수신 미검증"
	}
	d := core.ResponseDecision{Need: "unnecessary", Source: "ssh-systemd-revalidated", ServiceState: state, CheckedAt: next.captured, Address: n.Address, EvidenceCount: len(i.Evidence), Reason: note, NextAction: "재발 감시"}
	if err := c.store.ReconcileObservedRecovery(i.ID, d); err != nil {
		return "저장 전 대상 재확인 필요"
	}
	return note
}
