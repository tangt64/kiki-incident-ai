package main

import (
	"kiki-incident-ai/internal/core"
	"time"
)

func managerProof(i core.Incident, h *core.HostHistory, a, b causeSample, start time.Time) (core.ManagerProof, bool) {
	x, y := a.History[i.ID], b.History[i.ID]
	p := core.ManagerProof{Invocation: x.Invocation, Started: x.At, Finished: y.At}
	if h.Follow != nil {
		code := h.Follow.Code
		if fullContainer.MatchString(x.Follow[code]) && x.Follow[code] == y.Follow[code] {
			p.FollowCode, p.FollowID = code, x.Follow[code]
		}
	}
	return p, h.Scoped && h.User == "user@1002.service" && i.Host == "www.terminal-lab.kr" &&
		a.UID == 1002 && b.UID == a.UID && a.Boot != "" && b.Boot == a.Boot && a.Bus && b.Bus && x.UserBus && y.UserBus &&
		len(x.Invocation) == 32 && x.Invocation == y.Invocation && x.At >= start.Unix()-1 && y.At-x.At >= 4 &&
		time.Now().Unix() >= y.At && time.Now().Unix()-x.At <= 55
}
func assessUserDomain(r core.CauseReview, h *core.HostHistory, x, y hostSample) (bool, string) {
	if x.Invocation == "" || x.Invocation != y.Invocation || !x.UserBus || !y.UserBus {
		return false, ""
	}
	routes := fullContainer.MatchString(x.Routes) && x.Routes == y.Routes
	if note, ok := followNotes[r.Domain]; ok {
		return pairedSignal(r, h, x, y, r.Domain), note
	}
	switch r.Domain {
	case "migration":
		if len(h.Migrations) == 0 || len(x.Migrations) != len(h.Migrations) || len(y.Migrations) != len(h.Migrations) || len(h.Groups[r.Kind]) != r.Count || r.Count == 0 {
			return false, ""
		}
		for _, id := range h.Migrations {
			t := x.Migrations[id]
			if t <= r.Last.Unix() || t > x.At || t != y.Migrations[id] {
				return false, ""
			}
		}
		return true, "동일 VM·프로젝트 삭제 감사와 원본 작업 보존, 대기열 제거 및 15분 이상 미재발 확인 · 이전 성공 여부 미확정"
	case "scratch", "backup", "retention":
		return backupChecked(r.Domain, r.Last, x, y), backupNotes[r.Domain]
	case "pgbackup":
		return x.Backup > r.Last.Unix() && x.Backup <= x.At && x.Backup == y.Backup, "실패 후 백업 재실행 성공 · 카탈로그와 인증된 암호화 왕복 검증, 파일 크기 및 키 보존 2회 확인 · 전체 복원·알림 별도"

	case "perf":
		entries := h.Groups[r.Kind]
		if len(entries) != r.Count || len(entries) == 0 || len(h.AppIDs) == 0 || !routes || !fullContainer.MatchString(x.Generation) || x.Generation != y.Generation {
			return false, ""
		}
		cid := entries[0].Container
		for _, e := range entries {
			if e.Container != cid {
				return false, ""
			}
		}
		t := x.RetiredApps[cid]
		if pairedSignal(r, h, x, y, cid) {
			return true, "원본 지연 프레임과 실행 세대 대조 · 교체 앱 또는 동일 경로의 후속 처리 시간 및 양쪽 프록시 정상"
		}
		return fullContainer.MatchString(cid) && x.At-r.Last.Unix() >= 3600 && t == y.RetiredApps[cid] && t[0] > 0 && t[0] <= entries[0].Time.Unix() && r.Last.Unix() <= t[1] && t[1] < x.At-120 && t[2] > r.Last.Unix() && t[2] < x.At-120,
			"기존 앱 종료와 같은 Pod·포트의 후속 앱 정상 및 양쪽 프록시 전환 확인 · 구형 실행의 지연 경보만 종결, 개별 요청 결과는 미확정"
	case "unavailable":
		return fullContainer.MatchString(h.ValidationPod) && fullContainer.MatchString(h.SessionApp) && x.Session == h.SessionApp && x.Session == y.Session && x.At-r.Last.Unix() >= 3600,
			"검증 Pod의 세션 API 503 · 원본 요청 10줄과 동일 컨테이너·경로에서 JSON 정상 응답 2회 확인"
	case "proxy", "backend":
		return routes && fullContainer.MatchString(x.Frontend) && x.Frontend == y.Frontend,
			"배포·작업자 전환 기록 · 두 프록시의 운영 앱 2대·게시판·웹 및 공개 응답 2회 정상 · 개별 실습 연결의 성공을 의미하지 않음"
	case "nginx":
		return fullContainer.MatchString(x.Frontend) && x.Frontend == y.Frontend, "구성 검사 성공 출력 · 현재 웹 상태 및 HTML 응답 확인"
	case "stopped":
		return len(h.Stopped) == 1 && fullContainer.MatchString(x.Retired) && x.Retired == h.Stopped[0] && y.Retired == x.Retired && routes,
			"구형 컨테이너 정상 종료·전용 검사 타이머 소멸 · 교체 앱과 두 프록시 운영 경로 정상"
	case "bus":
		return x.At-r.Last.Unix() >= 3600, "사용자 버스 연결 재설정 후 직접 응답 및 1시간 경고 미재발"
	default:
		t, u := x.Timers[r.Domain], y.Timers[r.Domain]
		return t > r.Last.Unix() && u >= t && t <= x.At && u <= y.At, "동일 사용자 타이머 활성 · 장애 이후 작업 종료 코드 0 및 성공 상태 두 번 확인"
	}
}
