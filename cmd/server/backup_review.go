package main

import (
	"kiki-incident-ai/internal/core"
	"time"
)

var backupChildren = map[string]string{
	"terminal-lab-backup-guard.service":     "scratch",
	"terminal-lab-backup-retention.service": "retention",
	"terminal-lab-backup-watch.service":     "backup",
	"terminal-lab-postgres-backup.service":  "pgbackup",
}

var backupNotes = map[string]string{
	"resume":    "같은 동결 작업의 시작 판정 오류 · 후속 격리 복원, 전체 테이블 수 및 암호문 대조, 당시 재개 성공 확인 · 현행 예약 상태 별도",
	"scratch":   "임시 공간 점검 타이머 활성 · 후속 검사 보고서에 문제 없음 및 정상 종료 확인",
	"retention": "보존 정리 타이머 활성 · 72시간 정책 적용 보고서와 후속 실행 성공 확인",
	"backup":    "백업 감시 타이머 활성 · 후속 실행 성공, 검증본과 미전달 알림 없음 확인",
	"pgbackup":  "실패 이후 PostgreSQL 백업 실행 성공 · 암호화 왕복과 카탈로그 및 키 보존 확인",
}

// Older Loki events lack _COMM. Accept only exact paired unit failures, with a
// fresh independent receipt from the same user's SSH session in both samples.
func backupChild(i core.Incident, address string) string {
	child := core.UserChild(i)
	code := backupChildren[child]
	if len(i.Evidence) == 1 && child == "tl-v23-freeze-backup-resume-"+i.LastSeen.UTC().Format("20060102")+".service" {
		code = "resume"
	}
	if code == "" || i.Host != "www.terminal-lab.kr" || i.Unit != "user@1002.service" || i.Key != i.Host+"|"+i.Unit+"|user-unit|"+child ||
		i.Environment != "" || i.NodeID == "" || i.Demo || i.EvidenceLiveDemo || len(i.TaskRefs) > 0 || i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives) > 0 || len(i.ClusterEvidence) > 0 || len(i.Evidence) == 0 || len(i.Evidence) > 100 {
		return ""
	}
	seen := map[string]bool{}
	var last time.Time
	var failed, exited, legacy bool
	for _, e := range i.Evidence {
		if e.Time.IsZero() || e.EventID == "" || seen[e.EventID] || e.Container != "" || e.SessionUnit != "" || e.Severity != "error" && e.Severity != "warning" {
			return ""
		}
		seen[e.EventID] = true
		if e.Time.After(last) {
			last = e.Time
		}
		if e.Source == "loki:"+i.Host && e.Process == "" {
			legacy = true
		} else if e.Source != "ssh-journal:"+address || e.Process != "systemd" {
			return ""
		}
		switch e.Message {
		case child + ": Failed with result 'exit-code'.", child + ": Failed with result 'timeout'.":
			failed = true
		case child + ": Main process exited, code=exited, status=1/FAILURE":
			exited = true
		default:
			return ""
		}
	}
	if !last.Equal(i.LastSeen) || !failed || legacy && !exited {
		return ""
	}
	return code
}

func backupChecked(code string, last time.Time, x, y hostSample) bool {
	a, b := x.Timers[code], y.Timers[code]
	if code == "resume" {
		a, b = x.Resume, y.Resume
	}
	if code == "pgbackup" {
		a, b = x.Backup, y.Backup
	}
	return backupNotes[code] != "" && !last.IsZero() && x.At-last.Unix() >= 900 && a > last.Unix() && a <= x.At && a == b
}
