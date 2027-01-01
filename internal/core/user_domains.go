package core

import (
	"regexp"
	"strings"
)

// 사용자 관리자 저널은 같은 UID의 컨테이너와 타이머도 포함한다.
// 제목과 검사 코드는 고정 목록에서만 선택한다. 로그 본문은 명령에 넣지 않는다.
type userDomain struct{ name, note string }

var domains = map[string]userDomain{
	"retention":   {"백업 보존 정리 실패", "새 검증본 및 실제 보존 정책 실행 결과 필요 · 삭제 조건 완화 금지"},
	"pgbackup":    {"PostgreSQL 백업 생성 실패", "최근 실행의 종료 코드·카탈로그·암호화 파일 검증 필요 · 감시와 알림은 별도 판단"},
	"migration":   {"마이그레이션 관측 지연", "동일 리소스의 상태 전환 또는 종료 감사 이력 확인 필요 · 재발 중 종결 금지"},
	"guard":       {"고정 키 상태 점검 실패", "기존 키 보존 · 후속 점검 확인 필요"},
	"backup":      {"DB 백업 검증·알림", "백업 및 관리자 알림 실패 여부를 별도로 확인"},
	"timeout":     {"DB 쿼리 시간 초과", "작업과 실제 쿼리 후속 결과 확인 필요"},
	"fragment":    {"컨테이너 출력 경계", "닫는 중괄호만 수집됨 · 요청 결과 미확정"},
	"nginx":       {"웹 구성 검사 성공", "구문 검사 결과 및 현재 웹 확인 필요"},
	"proxy":       {"HAProxy 작업자 교체", "종료 시 누적 연결 통계 · 양쪽 현재 프록시와 경로 확인 필요"},
	"backend":     {"프록시 배포 전환", "후보와 현재 서비스 분리 · 활성 백엔드 검증 필요"},
	"tcp":         {"pasta 연결 종료", "TCP 중계 종료 · 개별 클라이언트 영향 확인"},
	"tls":         {"TLS 연결 협상 실패", "클라이언트별 실패 · 현재 인증서와 별도로 확인"},
	"perf":        {"API 지연·풀 계측 조각", "누락된 요청 문맥은 추정하지 않음 · 동일 요청 지연 확인 필요"},
	"conflict":    {"SSH 보안 그룹 충돌", "관리 표시 또는 규칙 불일치 · 기존 보안 그룹 보존"},
	"unavailable": {"HTTP 503 응답", "동일 환경 요청의 후속 응답 필요"},
	"heat":        {"VM 호스트 디스크 임계치", "볼륨 부팅 전환 · 컴퓨트 호스트 여유량 확인 필요"},
	"sweep":       {"클라우드 작업 정리 실패", "실패한 작업의 개별 결과 확인 필요"},
	"db-role":     {"DB 점검 계정 오류", "root 역할이 없는 DB에 점검 요청 · 역할 생성 금지"},
	"db-owner":    {"DB 소유자 복원 오류", "대상 역할 부재 · 복원 및 소유권 확인 필요"},
	"db-query":    {"DB 스키마·함수 불일치", "호출자와 쿼리 호환 여부 점검 · 스키마 변경 금지"},
	"db-auth":     {"DB 초기화 인증 경고", "원본 인스턴스의 인증 규칙·노출 범위 확인 필요"},
	"db-init":     {"DB 초기화·로케일", "임시 DB 여부와 초기화 결과 확인 필요"},
	"db-io":       {"DB 체크포인트·연결", "WAL 및 클라이언트 연결 확인 필요"},
	"sandbox":     {"미게시 실습 URL 404", "실습 게시 목록 및 경로 대조 필요"},
	"expires":     {"웹 캐시 헤더 중복", "응답 헤더 발행 경로 확인 필요"},
	"network":     {"컨테이너 통신 검사 실패", "임시 웹 검사와 메일 DNS 실패를 구분 · 동일 작업 성공 및 발송 확인 전 보류"},
	"bus":         {"사용자 버스 연결 재설정", "사용자 버스 상태 및 미재발 검증 필요"},
	"firewall":    {"비특권 유닛 IP 필터 제한", "기존 유닛을 종료해도 차단 여부는 미확인 · 후속 시스템 수준 IP 필터 적용 증명 필요"},
	"exit":        {"컨테이너 종료 코드 137", "종료 파일 기록 경합 · 종료 원인 확인 필요"},
	"stdin":       {"컨테이너 표준 입력 역압", "입력 버퍼 쓰기 지연 · 원래 작업의 완료와 무결성 확인 필요"},
	"stopped":     {"정지 컨테이너 검사 잔존", "동일 컨테이너의 종료와 타이머 제거 및 대체 경로 검증 필요"},
	"exec":        {"컨테이너 실행·관측 실패", "실행 시점 컨테이너 상태 대조 필요"},
	"deploy":      {"배포 정리 타이머", "동일 작업의 후속 성공 필요"},
	"health":      {"운영 컨테이너 상태 복원", "동일 작업의 후속 성공 필요"},
	"verify":      {"검증 Pod 상태 타이머", "운영 서비스와 별도 · 검증 작업의 후속 성공 필요"},
	"scratch":     {"DB 임시 공간 안전 검사", "안전 검사 후속 결과 확인 필요"},
	"missions":    {"실습 브라우저 검사", "이름 해석 및 브라우저 작업의 후속 성공 필요"},
	"capo":        {"CAPO 콘솔 생성", "프로비저닝 결과 확인 필요"},
	"expire":      {"실습 세션 만료 작업", "동일 작업의 후속 성공 필요"},
	"play":        {"실습 세션 정리 작업", "동일 작업의 후속 성공 필요"},
}
var userJobs = map[string]string{
	"Failed to start Terminal Lab verified backup retention (72h).":                          "retention",
	"Failed to start Terminal Lab PostgreSQL backup.":                                        "pgbackup",
	"terminal-lab-postgres-backup.service: Failed with result 'exit-code'.":                  "pgbackup",
	"terminal-lab-postgres-backup.service: Failed with result 'timeout'.":                    "pgbackup",
	"Failed to start Verify pinned Terminal Lab credential key without changing it.":         "guard",
	"Failed to start Terminal Lab backup verification and independent administrator alerts.": "backup",
	"Failed to start Clean verified stopped Terminal Lab deployment artifacts only.":         "deploy",
	"Failed to start Recover unhealthy Terminal Lab containers.":                             "health",
	"Failed to start Terminal Lab v2.1 verification pod health and identity refresh.":        "verify",
	"tlcs-v21-health.service: start operation timed out. Terminating.":                       "verify",
	"Failed to start Terminal Lab PostgreSQL scratch safety checks.":                         "scratch",
	"Failed to start Terminal Lab anonymous mission browser check.":                          "missions",
	"Failed to start New dedicated CAPO console provisioning.":                               "capo",
	"Failed to start Expire KI2 beta3 test sessions on CAPO 5.":                              "expire",
	"Failed to start KI2 beta4 CAPO5 stale session sweep.":                                   "play",
	"ki2-play-b3.service: start operation timed out. Terminating.":                           "play",
	"Failed to start new connection bus: Connection reset by peer":                           "bus",
	"(This warning is only shown for the first unit using IP firewalling.)":                  "firewall",
}
var stoppedCID = regexp.MustCompile("^Error: container ([a-f0-9]{64}) is not running$")
var userPatterns = []struct {
	code  string
	match *regexp.Regexp
}{
	{"timeout", regexp.MustCompile("^[0-9:. -]+ UTC [[]\\d+[]] ERROR:  canceling statement due to statement timeout$")},
	{"backup", regexp.MustCompile("^([0-9:. -]+ UTC [[]\\d+[]] STATEMENT:  WITH admins AS [(]SELECT id FROM users.*|[(]SELECT 1 FROM user_notifications WHERE user_id=users.id AND type='pg_backup_guard'.*|INSERT INTO user_notifications [(]id,user_id,type,title,body,link_section,metadata_json.*|SELECT [(]SELECT coalesce[(]max[(]id[)],0[)] FROM user_notifications[)].*|관리자 알림 DB 연결 실패|[0-9: -]+ KST','admin','[{]\"backup\": \"db\", .+)$")},
	{"proxy", regexp.MustCompile("^[[]WARNING[]] +[(][0-9]+[)] : Proxy [a-zA-Z0-9_.:-]+ stopped [(]cumulated conns: FE: [0-9]+, BE: [0-9]+[)][.]$")},
	{"backend", regexp.MustCompile("^[[]WARNING[]] +[(][0-9]+[)] : Server portal_(web/web(_candidate)?|app/portal[12]) (is (UP(/READY)?|going DOWN|DOWN),?|enters drain|was DOWN) .+$")},
	{"tls", regexp.MustCompile("^[0-9a-f:.]+:[0-9]+ [[][^]]+[]] https_in/[0-9]+: SSL handshake failure$")},
	{"stdin", regexp.MustCompile("^conmon [a-f0-9]{20} <pwarnf>: Failed to write to fd container stdin: Resource temporarily unavailable$")},
	{"exit", regexp.MustCompile("^conmon [a-f0-9]{20} <error>: Failed to write 137 to container exit file: Failed to create file .+/exit[.][a-zA-Z0-9]+.: No such file or directory$")},
	{"sandbox", regexp.MustCompile("^([0-9]+ x-sandbox 접속 HTTP 404|[0-9/]+ [0-9:]+ [[]error[]] .+open[(][)] \"/srv/minute/state/current/x-sandbox.html\" failed [(]2: No such file or directory[)].*)$")},
	{"expires", regexp.MustCompile("^[0-9/]+ [0-9:]+ [[]warn[]] .+upstream sent duplicate header line: \"Expires: .+$")},
	{"db-role", regexp.MustCompile("^[0-9:. -]+ UTC [[]\\d+[]] FATAL:  role \"root\" does not exist$")},
	{"db-owner", regexp.MustCompile("^[0-9:. -]+ UTC [[]\\d+[]] (ERROR:  role \"tlcs_public\" does not exist|STATEMENT:  ALTER TABLE public.tlcs_workspaces OWNER TO tlcs_public;?)$")},
	{"db-query", regexp.MustCompile("^[0-9:. -]+ UTC [[]\\d+[]] (ERROR:  (function jsonb_object_length[(]jsonb[)]|column \"unit\") does not exist at character [0-9]+|STATEMENT:  select course_id,unit from tlcs_sessions where .+)$")},
	{"db-io", regexp.MustCompile("^[0-9:. -]+ UTC [[]\\d+[]] (LOG:  (checkpoints are occurring too frequently|could not receive data from client:)|HINT:  Consider increasing the configuration parameter).*$")},
	{"db-init", regexp.MustCompile("^([0-9:. -]+ UTC [[]\\d+[]] (LOG:  (starting PostgreSQL|listening on|database system (was shut down|is ready))|WARNING:  no usable system locales were found).*|sh: (line [0-9]+: )?locale: not found)$")},
	{"db-auth", regexp.MustCompile("^(initdb: (warning: enabling \"trust\" authentication for local connections|hint: You can change this by editing pg_hba.conf.*)|In Docker's default configuration, this is effectively any other|container on the same system[.]|It is not recommended to use POSTGRES_HOST_AUTH_METHOD=trust[.] Replace|it with \"-e POSTGRES_PASSWORD=.+|\"docker run\"[.]|[*]{70,90})$")},
	{"conflict", regexp.MustCompile("^(code: 'XTERM_SSH_GROUP_CONFLICT',|status(Code)?: 409,?|[[]cloud-console[]] POST /api/cloud-console/instances/:id/terminal/ssh-access failed for user [0-9]+: Error: .+|at (async )?[^\\r\\n]*(file:///app/server/(cloud-xterm-ssh-access|cloud-project-lifecycle-lock|index).js|node:internal/process/task_queues):[0-9]+:[0-9]+[)]?( [{])?|path: '/api/cloud-console/instances/[a-f0-9-]+/terminal/ssh-access',)$")},
	{"heat", regexp.MustCompile("^([[]heat[]] host disk pressure detected; booting VM from Cinder volume [{]|(courseId|templateName|projectName|thresholdPercent|host|diskUsedPercent|bootVolumeSize|bootVolumeType): .+)$")},
	{"perf", regexp.MustCompile("^([[]perf[]] (postgres-pool-wait|slow-api) [{].*|dbPool: [{] initialized: true, max: .+[}]|requestId: '[a-zA-Z0-9_-]+',|path: '/api/[^']+',|method: '(GET|POST)',|status: (200|304),|role: '(primary|replica)',|initialized: true,|(max|total|idle|waiting|instance|ms): [0-9]+,?)$")},
	{"network", regexp.MustCompile("^(wget: (download timed out|can't connect to remote host .+: Connection refused)|delivery error gaierror)$")},
	{"missions", regexp.MustCompile("^(apiRequestContext.get: getaddrinfo EAI_AGAIN www.terminal-lab.kr|Call log:|- (→ GET https://.+|user-agent: Mozilla/.+|accept: [*]/[*]|accept-encoding: gzip,deflate,br))$")},
	{"sweep", regexp.MustCompile("^[[]cloud-console-recovery[]] stale action sweep completed [{] trigger: 'scheduled', checked: [0-9]+, completed: [0-9]+, failed: [1-9][0-9]* [}]$")},
}
var pastaIssue = regexp.MustCompile("^(Flow [0-9]+ [(]TCP connection( [(]spliced[)])?[)]: (shutdown[(][)] (on HOST|failed)|Splicing to HOST socket|ERROR on epoll_ctl[(][)])|: (No such file or directory|Transport endpoint is not connected|Broken pipe))$")
var firewallIssue = regexp.MustCompile("^libpod-[a-f0-9]{64}[.]scope: unit configures an IP firewall, but not running as root[.]$")

var deferredMigration = regexp.MustCompile(`^\[migration\] observation deferred [a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func domainCode(e Evidence, loki bool, m string) string {
	if e.Severity != "error" && e.Severity != "warning" {
		return ""
	}
	if loki || e.Process == "systemd" && e.Container == "" {
		if code := userJobs[m]; code != "" {
			return code
		}
		if firewallIssue.MatchString(m) {
			return "firewall"
		}
	}
	if (loki || e.Process == "pasta" && e.Container == "") && pastaIssue.MatchString(m) {
		return "tcp"
	}
	if !loki && (e.Process != "conmon" || !containerUID.MatchString(e.Container) && !(e.Container == "" && strings.HasPrefix(m, "conmon "))) {
		return ""
	}
	if !loki && containerUID.MatchString(e.Container) && deferredMigration.MatchString(m) {
		return "migration"
	}
	if stoppedCID.MatchString(m) {
		return "stopped"
	}
	switch m {
	case "conmon observation failed", "Error: can only create exec sessions on running containers: container state improper":
		return "exec"
	case "status: 503,":
		return "unavailable"
	case "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok", "nginx: configuration file /etc/nginx/nginx.conf test is successful":
		return "nginx"
	}
	for _, p := range userPatterns {
		if p.match.MatchString(m) {
			return p.code
		}
	}
	return ""
}
