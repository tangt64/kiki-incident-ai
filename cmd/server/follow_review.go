package main

import (
	"kiki-incident-ai/internal/core"
	"time"
)

var followNotes = map[string]string{
	"tls":      "루프백 TLS 협상 경고 · 최근 1시간 동일 경고 없음, 인증서 검증과 양쪽 프록시 정상 · 외부 클라이언트는 별도",
	"timeout":  "백업 알림 SQL 시간 초과 · 원본 PID와 알림 유형, 이후 복구 알림 저장, 점검 타이머 성공 확인 · 백업 자체는 별도",
	"db-query": "진단 SQL 호환 오류 · 원본 DB별 current_unit과 jsonb_object_keys 대체 조회 성공 및 미재발",
	"db-role":  "잘못된 root 접속 시도 · 동일 DB에 구성된 역할로 읽기 성공, root 역할 없음 및 1시간 미재발",
	"fragment": "단독 출력 조각 · 원본에서 서비스 상태 GET 200 확인, 기존 앱 교체와 후속 동일 경로 응답 정상",
	"exit":     "구형 앱 종료 파일 기록 경합 · 같은 컨테이너의 재기동 후 정상 종료, 후속 앱·양쪽 프록시 정상 · 최초 강제 종료 원인은 미확정",
	"sandbox":  "미게시 x-sandbox 경로 · 현재 게시 목록에 없음, 공개 실습 경로 및 후속 브라우저 검사 정상",
	"exec":     "관측 지연과 교체된 컨테이너 검사 · 원본 작업 대조, 후속 타이머와 새 앱의 실제 응답 정상",
	"expires":  "중복 캐시 헤더 · 원본 웹 경로 및 공개 로그인 응답의 Expires 단일 발행 확인",
	"tcp":      "중계 연결 종료 · 사용자 Pod 및 포트·HTTPS 검증, 같은 경고 1시간 미재발 · 개별 연결은 별도",
	"stdin":    "컨테이너 입력 역압 · 원래 작업의 구간별 단일 실행과 종료 코드 0 확인",
	"sweep":    "클라우드 작업 정리 · 후속 정리 성공 및 보류 작업 없음",
	"db-owner": "네트워크와 영구 볼륨이 없는 과거 복원 작업 종료 · 원본 테이블 소유자와 격리 스키마 재시험 확인 · 전체 데이터 복원은 별도",
	"db-auth":  "대상 DB의 인증 규칙과 외부 노출 범위 검증",
	"db-io":    "대상 DB의 체크포인트 및 접속 회복 확인",
	"db-init":  "운영 DB 로케일 또는 일회성 검증 DB의 정상 종료 및 삭제 확인",
}

func followServices(code string) []string {
	switch code {
	case "timeout":
		return []string{"terminal-lab-postgres", "terminal-lab-backup-watch.service"}
	case "db-role":
		return []string{"terminal-lab-postgres", "tlcs400-db"}
	case "db-query":
		return []string{"tlcs-public-db470", "poorexam-v23-db"}
	case "sandbox":
		return []string{"terminal-lab-minute", "tlab-minute-missions.service"}
	case "sweep":
		return []string{"terminal-lab-postgres"}
	case "db-auth", "db-init", "db-io", "db-owner":
		return []string{"tlcs930-restore", "tlcs-public-db470"}
	case "stdin":
		return []string{"terminal-lab-app"}
	default:
		return []string{"terminal-lab-proxy-a", "terminal-lab-proxy-b", "terminal-lab-pod.service", "terminal-lab-health-recovery.service", "terminal-lab-app-green1288", "terminal-lab-app-2-green1288", "terminal-lab-v3-nginx"}
	}
}

func pairedSignal(r core.CauseReview, h *core.HostHistory, x, y hostSample, key string) bool {
	if h.Follow == nil || h.Follow.Code != r.Domain || !h.Scoped || h.User != "user@1002.service" ||
		len(h.Groups[r.Kind]) != r.Count || r.Count <= 0 || x.At-r.Last.Unix() < int64(time.Hour/time.Second) ||
		y.At-x.At < 4 || x.Follow[key] != y.Follow[key] || !fullContainer.MatchString(x.Follow[key]) {
		return false
	}
	n := 0
	for id, stamps := range h.Follow.Targets {
		if key == r.Domain || key == id {
			n += len(stamps)
		}
	}
	return n == r.Count
}
