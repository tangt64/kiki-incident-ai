package core

import (
	"regexp"
	"strings"
	"time"
)

const (
	UserBusHistory  = "사용자 D-Bus 헤더 오류"
	UserPipeHistory = "사용자 웹 타이머 출력 중단"
	UserExitHistory = "일회성 컨테이너 메모리 통계 경고"
	MinuteHistory   = "실습 페이지 파일 권한"
	WorkerHistory   = "웹 작업자 정상 수명주기"
)

var busDisconnect = regexp.MustCompile("^Peer :[0-9]+[.][0-9]+ is being disconnected as it sent a message with an invalid header[.]$")
var conmonExit = regexp.MustCompile("^conmon ([a-f0-9]{20}) <nwarn>: Failed to open cgroups file: /sys/fs/cgroup/user[.]slice/user-([0-9]+)[.]slice/user@([0-9]+)[.]service/user[.]slice/libpod-([a-f0-9]{64})[.]scope/container/memory[.]events$")
var minuteDenied = regexp.MustCompile(`^[0-9/]+ [0-9:]+ \[error\] [0-9]+#[0-9]+: \*[0-9]+ open\(\) "/srv/minute/state/current/(home|[cs][123])\.html" failed \(13: Permission denied\), client: .+, request: "GET /try/([cs][123]/)? HTTP/1[.]1"`)
var workerNotice = regexp.MustCompile(`^[0-9/]+ [0-9:]+ \[notice\] [0-9]+#[0-9]+: (exit|exiting|start worker process(es| [0-9]+)|gracefully shutting down|worker process [0-9]+ exited with code 0|signal [0-9]+ \((SIGCHLD|SIGIO|SIGQUIT)\) received( from [0-9]+|, shutting down)?|using the "epoll" event method|nginx/[0-9.]+|built by gcc [0-9.]+ \(Alpine [0-9.]+\)|OS: Linux [a-zA-Z0-9._-]+|getrlimit\(RLIMIT_NOFILE\): [0-9]+:[0-9]+)$`)

func userGroup(i Incident) bool {
	return i.Environment == "" && i.Key == i.Host+"|"+i.Unit && userManager.MatchString(i.Unit) && i.NodeID != ""
}

func userSignal(i Incident, e Evidence, h *HostHistory) (string, string) {
	m := strings.TrimSpace(e.Message)
	ssh := strings.HasPrefix(e.Source, "ssh-journal:")
	loki := e.Source == "loki:"+i.Host && e.Process == "" && e.Container == ""
	if e.Time.IsZero() || e.EventID == "" || e.Time.After(i.LastSeen) || e.SessionUnit != "" || strings.ContainsAny(m, "\r\n") || (!ssh && !loki) {
		return "", ""
	}
	if ssh {
		if h.Source == "" {
			h.Source = e.Source
		}
		if h.Source != e.Source {
			h.Source = "mixed"
		}
	}
	switch {
	case ssh && e.Process == "dbus-broker" && e.Severity == "warning" && e.Container == "" && busDisconnect.MatchString(m):
		return UserBusHistory, "사용자 버스 응답 및 동일 경고 미재발 검증 필요"
	case e.Severity == "error" && e.Container == "" && (loki || e.Process == "systemctl") && m == "Failed to print table: Broken pipe":
		h.Pipe = append(h.Pipe, e.Time.UnixMicro())
		return UserPipeHistory, "타이머 원본 및 출력 상태 검증 필요"
	case loki && e.Severity == "error" && conmonExit.MatchString(m):
		fields := conmonExit.FindStringSubmatch(m)
		if strings.HasPrefix(fields[4], fields[1]) && fields[2] == fields[3] && i.Unit == "user@"+fields[2]+".service" {
			if h.Exits == nil {
				h.Exits = map[string]int64{}
			}
			h.Exits[fields[4]] = e.Time.UnixMicro()
			return UserExitHistory, "동일 컨테이너의 정상 종료·삭제와 후속 성공을 대조해야 함"
		}
	case ssh && e.Process == "conmon" && containerUID.MatchString(e.Container) && e.Severity == "error":
		if workerNotice.MatchString(m) {
			return WorkerHistory, "웹 프로세스의 정상 알림 · 현재 웹 응답 확인 필요"
		}
		if v := minuteDenied.FindStringSubmatch(m); v != nil && ((v[1] == "home" && v[2] == "") || v[2] == v[1]+"/") {
			if h.Minute == "" {
				h.Minute = e.Container
			}
			if h.Minute != e.Container {
				h.Minute = "mixed"
			}
			return MinuteHistory, "원본 실습 웹 컨테이너와 해당 파일 응답 확인 필요"
		}
		if m == "code: 'XTERM_SSH_GROUP_CONFLICT'," {
			return "SSH 보안 그룹 충돌", "대상 요청과 보안 그룹 충돌 확인 필요 · SSH 설정 변경 금지"
		}
		if m == "status: 409," {
			return "HTTP 409 응답", "요청 충돌 원인과 이후 결과 확인 필요"
		}
		if m == "status: 503," {
			return "HTTP 503 응답", "동일 요청의 환경과 정상 응답 확인 필요"
		}
	}
	if strings.Contains(m, "function jsonb_object_length(jsonb) does not exist") {
		return "DB 함수 호출 오류", "실패한 쿼리와 호환되는 후속 쿼리 확인 필요"
	}
	if strings.HasPrefix(m, "Failed to start ") && e.Process == "systemd" {
		return "하위 작업 시작 실패", "대상 유닛 식별 및 후속 성공 검증 필요"
	}
	return "", ""
}

func userCauseReady(i Incident, r CauseReview, start time.Time) bool {
	if !userGroup(i) && !userScope(i) || !r.Verified || r.Count <= 0 || r.Last.IsZero() || start.Sub(r.Last) < 15*time.Minute {
		return false
	}
	if userScope(i) && verifiableDomain(r.Domain) && (domains[r.Domain].name == r.Kind || r.Domain == "perf" && i.Key == userKey(i, "perf") && strings.HasPrefix(r.Kind, domains["perf"].name+" · ")) {
		return true
	}
	switch r.Kind {
	case UserBusHistory, UserPipeHistory, UserExitHistory, MinuteHistory, WorkerHistory:
		return true
	}
	return false
}
