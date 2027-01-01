package main

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed review_probe.py
var reviewProbeBody string

//go:embed route_probe.py
var routeProbe string

var reviewProbe = journalWindow + "\n" + reviewProbeBody + "\n" + routeProbe

func checkedObservation(q observedQuery, first, second string) string {
	boot, a, ok := strings.Cut(first, ":")
	next, b, ok2 := strings.Cut(second, ":")
	if !ok || !ok2 || boot == "" || boot != next || a == "" || b == "" {
		return ""
	}
	if q.Kind == "ssh-write-reset" && a != "quiet" || q.Kind == "timer-recovered" && a != "completed" {
		return ""
	}
	if q.Kind == "loki-query" || q.Kind == "loki-rates" {
		prev, err := strconv.ParseInt(a, 10, 64)
		now, err2 := strconv.ParseInt(b, 10, 64)
		if err != nil || err2 != nil || prev <= 0 || now <= prev {
			return ""
		}
	} else if a != b {
		return ""
	}
	if q.Kind == "root-denied" && a != "denied" || q.Kind == "reset" && !resetScope.MatchString(a) {
		return ""
	}
	if q.Kind == "latency" && strings.HasPrefix(a, "deploy:") {
		if len(q.Routes) == 0 || !fullContainer.MatchString(q.Container) || !fullContainer.MatchString(strings.TrimPrefix(a, "deploy:")) {
			return ""
		}
		return "Podman 삭제·동일 이름 재배포 이력과 정상 대체 앱 확인 · 각 경로 최근 성공 3건 이상, 1초 미만 두 차례 검증"
	}
	if q.Kind == "latency" && strings.HasPrefix(a, "timing:") {
		if len(q.Routes) == 0 || !fullContainer.MatchString(q.Container) || a != "timing:"+q.Container {
			return ""
		}
		return "동일 인스턴스·경로별 최근 성공 요청 3건 이상, 응답 1초 미만 · 두 차례 확인"
	}
	if q.Kind == "child" && a != "success" && a != "oneshot" {
		return ""
	}
	if q.Kind == "child" && a == "oneshot" {
		return "동일 사용자 일회성 작업의 후속 실행 성공과 종료 코드 0을 두 차례 확인"
	}
	if q.Kind == "timer" && a == "retired" {
		return reviewNotes["retired"]
	}
	if q.Kind == "latency" && strings.HasPrefix(a, "route:") {
		if q.RouteSince <= 0 || q.RouteSince > q.At || !fullContainer.MatchString(strings.TrimPrefix(a, "route:")) {
			return ""
		}
		return "구형 인스턴스의 해당 API 경로 이관 확인 · 게시판 서비스 유지, 양쪽 프록시·현행 앱 2대·공개 상태 API 정상 · 인증 API 전체 성능 판정 제외"
	}
	if (q.Kind == "timer" || q.Kind == "latency") && !fullContainer.MatchString(a) {
		return ""
	}
	return reviewNotes[q.Kind]
}

var resetScope = regexp.MustCompile(`^session-[0-9]+\.scope$`)

// 유닛 이름 없이 들어온 PAM 로그는 별도의 접속 장애로 단정하지 않는다.
// 같은 노드의 실제 sshd 거부 원본에 전 건이 일대일 대응할 때만 함께 검증한다.
func pairedDenials(extra, primary core.Incident) bool {
	if extra.Unit != "" || extra.Host != primary.Host || extra.NodeID != primary.NodeID || extra.Key != extra.Host+"|loki:"+extra.Host ||
		extra.Environment != "" || len(extra.Evidence) == 0 || extra.ArchivedEvidenceCount != 0 || len(extra.EvidenceArchives) > 0 ||
		len(extra.ClusterEvidence) > 0 || time.Since(extra.LastSeen) < core.SessionQuiet || specificObservation(primary).Kind != "root-denied" {
		return false
	}
	used := map[int]bool{}
	for _, e := range extra.Evidence {
		if !observedLog(extra, e, "loki:"+extra.Host) || strings.TrimSpace(e.Message) != "password check failed for user (root)" {
			return false
		}
		found := -1
		for j, x := range primary.Evidence {
			delta := x.Time.Sub(e.Time)
			if delta >= 0 && delta <= 5*time.Millisecond && pamRoot.MatchString(strings.TrimSpace(x.Message)) {
				if found != -1 || used[j] {
					return false
				}
				found = j
			}
		}
		if found == -1 {
			return false
		}
		used[found] = true
	}
	return true
}

// 종결할 수 있는 신호의 전체 형태를 검사한다. 모호한 인증 실패나
// 컨테이너 stderr 일반 경고에는 이 규칙을 적용하지 않는다.
var rateDeadline = regexp.MustCompile(`^level=error ts=[0-9T:.Z+-]+ caller=ratestore\.go:[0-9]+ msg="unable to get stream rates from ingester" ingester=([0-9.]+):9095 err="rpc error: code = DeadlineExceeded desc = context deadline exceeded"$`)

func isolatedServiceSignal(i core.Incident) string {
	if len(i.Evidence) == 0 || time.Since(i.LastSeen) < 30*time.Minute || i.LastSeen.IsZero() {
		return ""
	}
	last := false
	timeout := false
	for _, e := range i.Evidence {
		if e.EventID == "" || !strings.HasPrefix(e.Source, "ssh-journal:") || e.Source != i.Evidence[0].Source || e.Time.IsZero() || e.Time.After(i.LastSeen) || e.SessionUnit != "" || e.MemoryPressure || e.RootDiskPressure {
			return ""
		}
		if e.Time.Equal(i.LastSeen) {
			last = true
		}
		m := strings.TrimSpace(e.Message)
		switch i.Unit {
		case "sshd.service":
			if len(i.Evidence) != 1 || e.Process != "sshd-session" || e.Container != "" || e.Severity != "error" || m != "error: send_error: write: Connection reset by peer" {
				return ""
			}
		case "podman-restart.service":
			if !fullContainer.MatchString(e.Container) || e.Container != i.Evidence[0].Container || e.Process != "conmon" || e.Severity != "error" {
				return ""
			}
			match := rateDeadline.FindStringSubmatch(m)
			if match == nil {
				return ""
			}
			if _, err := netip.ParseAddr(match[1]); err != nil {
				return ""
			}
		case "kiki-keycloak-octavia-apply.service":
			if e.Process != "systemd" || e.Container != "" || e.Severity != "error" && e.Severity != "warning" {
				return ""
			}
			switch m {
			case i.Unit + ": start operation timed out. Terminating.", i.Unit + ": Failed with result 'timeout'.":
				timeout = true
			case "Failed to start Synchronize Octavia HA sources to the Keycloak backend.", i.Unit + ": Main process exited, code=killed, status=15/TERM":
			default:
				return ""
			}
		default:
			return ""
		}
	}
	if !last {
		return ""
	}
	switch i.Unit {
	case "sshd.service":
		return "ssh-write-reset"
	case "podman-restart.service":
		return "loki-rates"
	case "kiki-keycloak-octavia-apply.service":
		if timeout {
			return "timer-recovered"
		}
	}
	return ""
}

var rejectedRoot = regexp.MustCompile(`^Failed password for root from ([0-9A-Fa-f:.]+) port [0-9]{1,5} ssh2$`)
var pamRoot = regexp.MustCompile(`^pam_unix\(sshd:auth\): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=([0-9A-Fa-f:.]+) +user=root$`)
var peerReset = regexp.MustCompile(`^Read error from remote host [0-9a-fA-F:.]+ port [0-9]{1,5}: Connection reset by peer$`)
var cancelledQuery = regexp.MustCompile(`^ts=[0-9T:.Z+-]+ caller=spanlogger\.go:[0-9]+ middleware=QueryShard\.astMapperware org_id=fake user=fake level=warn msg="failed mapping AST" err="context canceled" query="\{job=\\"journal\\"\}"$`)

func specificObservation(i core.Incident) (q observedQuery) {
	if len(i.Evidence) == 0 || i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives) > 0 || i.Environment != "" || len(i.ClusterEvidence) > 0 || i.LastSeen.IsZero() {
		return
	}
	q.At = i.LastSeen.Unix()
	q.Unit = i.Unit
	if i.Key != i.Host+"|"+i.Unit {
		return
	}
	if kind := isolatedServiceSignal(i); kind != "" {
		q.Kind = kind
		q.Container = i.Evidence[0].Container
		return
	}
	age := time.Since(i.LastSeen)
	switch {
	case i.Unit == "sshd.service" && age >= core.SessionQuiet:
		// 출처가 명확한 과거 root 비밀번호 거부만 대상으로 한다.
		seen := map[string]bool{}
		for _, e := range i.Evidence {
			if !observedLog(i, e, "loki:"+i.Host) {
				return
			}
			m := strings.TrimSpace(e.Message)
			if m == "password check failed for user (root)" {
				continue
			}
			match := rejectedRoot.FindStringSubmatch(m)
			if match == nil {
				match = pamRoot.FindStringSubmatch(m)
			}
			if match == nil {
				return
			}
			ip, err := netip.ParseAddr(match[1])
			if err != nil {
				return
			}
			if !seen[ip.String()] {
				q.Peers = append(q.Peers, ip.String())
				seen[ip.String()] = true
			}
		}
		if len(q.Peers) > 0 && len(q.Peers) <= 4 {
			q.Kind = "root-denied"
		}
	case i.Unit == "session.scope" && age >= time.Hour && len(i.Evidence) == 1:
		e := i.Evidence[0]
		m := strings.TrimSpace(e.Message)
		if observedLog(i, e, "loki:"+i.Host) && peerReset.MatchString(m) && e.Time.Equal(i.LastSeen) {
			q.Kind = "reset"
			q.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte(m)))
			q.Micros = e.Time.UnixMicro()
		}
	case i.Unit == "podman-restart.service" && age >= 5*time.Minute:
		cid := i.Evidence[0].Container
		if !fullContainer.MatchString(cid) {
			return
		}
		for _, e := range i.Evidence {
			if !strings.HasPrefix(e.Source, "ssh-journal:") || !observedLog(i, e, i.Evidence[0].Source) || e.Process != "conmon" || e.Container != cid || !cancelledQuery.MatchString(strings.TrimSpace(e.Message)) {
				return
			}
			if e.Time.Equal(i.LastSeen) {
				q.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(e.Message))))
				q.Micros = e.Time.UnixMicro()
			}
		}
		if q.Digest == "" {
			return
		}
		q.Kind = "loki-query"
		q.Container = cid
	}
	return
}

func observedLog(i core.Incident, e core.Evidence, source string) bool {
	return !e.Time.IsZero() && !e.Time.After(i.LastSeen) && e.Source == source && e.Severity == "error"
}

func reviewHint(i core.Incident) string {
	switch {
	case i.Environment == "validation":
		if core.IsLatency(i) {
			return "검증 환경 · 동일 인스턴스 경로별 응답 시간 확인 필요 · 운영 복구 제외"
		}
		if core.IsContainerTask(i) {
			return "검증 환경 · 같은 작업의 후속 성공 확인 필요 · 운영 복구 제외"
		}
		if strings.HasSuffix(i.Key, "|pasta") {
			return "검증 환경 · 해당 Pod의 네트워크 경고와 통신 상태 확인 필요"
		}
		for _, r := range i.CauseChecks {
			switch r.Kind {
			case "DB 스키마·쿼리", "DB 점검 계정 오류":
				return "검증 환경 · DB 계정과 누락된 스키마를 분리 확인 · 운영 복구 제외"
			case "클라우드 정리 작업":
				return "검증 환경 · 클라우드 인증 및 실패 요청의 후속 성공 확인 필요 · 운영 복구 제외"
			}
		}
		return "검증 환경 · 해당 Pod에서 원인별 재검증 필요 · 운영 복구 제외"
	case core.IsLatency(i):
		return "HTTP 성공 응답 지연 · 기존 인스턴스의 경로별 지연 또는 교체 이력 검증 필요"
	case strings.HasPrefix(i.Key, i.Host+"|loki:") && i.Unit == "":
		for _, e := range i.Evidence {
			if strings.Contains(e.Message, "password check failed") {
				return "인증 거부 · 원본 인증 서비스와 접속 주체 확인 필요"
			}
		}
	}
	return ""
}
