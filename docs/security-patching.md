# 보안 검사와 수동 승인 패치 통합

기존 Daybreak의 45초 설정 검사와 별도로, OpenSCAP·Trivy·Grype 결과와 패치
변경안을 조회하고 수동 승인 작업을 관리합니다. 장애 복구·autopilot·LLM 의견은
패치 승인으로 전환되지 않습니다. 기존 인증·CSRF·조회자/관리자 역할을 사용합니다.

OpenSCAP 실제 검사·상세 결과·Incident/RAG·재검사는 별도 활성화 옵션으로 추가했습니다.
[로컬 통합 및 검증 안내](openscap-local.md)를 함께 확인하세요. 아래의 수동 패치 실행 승인과는 별개입니다.

## 구성

- `internal/securitypatch`: 고정 작업기 URL, 역할 검사, 승인 범위·영수증 확인,
  비동기 순차 작업 호출, 감사 기록, 노드 잠금 유지·재시작 후 복원.
- `cmd/server/security_patching.go`: 기존 등록 노드와 SSH 포트에 맞춰
  `Store.AcquireNodeWork`를 연결합니다. 외부 요청으로 주소·포트·명령을 받지 않습니다.
- `integrations/security-worker`: 터미널랩에서 검증한 동일 Node.js 승인/패치 엔진,
  검사 결과 reader와 별도 인증 HTTP 작업기. 기존 incident-ai 실행 이미지에
  Node.js를 추가하지 않습니다. 이 디렉터리는 별도 Linux 프로세스로 실행합니다.
- 보안 검사 메뉴: OpenSCAP·Daybreak 결과와 조치·재검사 이력을 제공합니다.
  수동 승인 패치 엔진은 기본 비활성이며 별도 패치 UI는 이번 배포에 포함하지 않습니다.

패키지/컨테이너를 실제로 바꾸는 환경별 레시피는 별도 검토·등록해야 합니다.
패치 실행은 기본 비활성입니다. 초기 패치 엔진 구현 시험에서는 운영 변경을 수행하지 않았습니다.
이후 별도 승인으로 배포한 OpenSCAP 검사·메뉴 및 노드 조치는 [운영 기록](security-menu-production-20261105.md)에 구분해 기록했습니다.

## 작업기 준비

격리된 운영자 전용 경로에서 아래 CLI의 init/inventory/approve/apply/rollback
계약을 사용합니다. 승인 키는 웹·Go 컨테이너에 복사하지 않습니다.
자세한 형식은 `integrations/security-worker/deploy/security-patching/README.md`를 참고하세요.

```text
node integrations/security-worker/deploy/security-patching/cli.mjs init /private/security-worker
```

추측하기 어려운 서로 다른 읽기/제어 토큰을 생성해 소유자만 읽는 파일에 저장합니다.
운영용 Node.js는 패치된 지원 버전과 고정 이미지 digest를 사용해야 합니다.
작업기 환경변수:

```text
SECURITY_WORKER_ROOT=/private/security-worker
SECURITY_WORKER_READ_TOKEN_FILE=/private/tokens/read
SECURITY_WORKER_CONTROL_TOKEN_FILE=/private/tokens/control
SECURITY_WORKER_DRIVER_MAP_FILE=/private/approved-drivers.json
SECURITY_INSPECTION_REPORT_PATH=/private/reports/security-inspection.json
SECURITY_WORKER_PORT=8098
SECURITY_WORKER_EXECUTION_ENABLED=false
```

`approved-drivers.json`은 검토된 작업 ID를 고정 레시피 파일의 절대 경로에 매핑합니다.
계획·레시피·키 파일을 HTTP 요청으로 업로드하거나 임의 명령을 지정하지 않습니다.
작업기는 loopback에만 listen하고, 브라우저 Origin 요청을 거부하며, 읽기 토큰으로
승인·실행할 수 없습니다. `node integrations/security-worker/worker.mjs`로 시작합니다.

Trivy/Grype 시험 데이터와 OpenSCAP 일부 규칙 결과의 기존 범위·stale 표시는
그대로 유지됩니다. 실제 이미지/SBOM 전체 검사를 완료한 것으로 바꾸지 않습니다.
기존 제한 검사 작업기가 만든 정규화 보고서 파일을 `SECURITY_INSPECTION_REPORT_PATH`에
별도로 게시합니다. 검사 설치·스케줄·자동 remediation을 이 API가 실행하지 않습니다.

## incident-ai 연결

```text
INCIDENT_SECURITY_WORKER_URL=http://127.0.0.1:8098
INCIDENT_SECURITY_WORKER_READ_TOKEN_FILE=/private/tokens/read
INCIDENT_SECURITY_WORKER_CONTROL_TOKEN_FILE=/private/tokens/control
INCIDENT_SECURITY_PATCH_BINDINGS_FILE=/private/registered-patch-targets.json
INCIDENT_SECURITY_PATCH_EXECUTION_ENABLED=false
```

원격 연결은 HTTPS가 필요하고 redirect는 허용하지 않습니다. 제어 토큰 설정을
생략하면 읽기 전용으로 연결할 수 있습니다. bindings는 작업 target ID를 기존
등록 노드 host 이름에 매핑합니다. 주소·포트는 현재 노드 등록/SSH 설정에서 찾고,
승인 후 바뀌면 실행을 거부합니다. 한 노드의 여러 컴포넌트는 같은 실제 SSH
주소:포트 잠금을 공유합니다. 모든 대상 잠금은 정렬해 획득합니다.

컨트롤러용 catalog의 각 target에는 `nodeId`(등록 노드 host 이름)와
`workKeyDigest`(등록된 `ADDRESS:PORT` 문자열의 UTF-8 SHA-256)를 넣습니다.
이 값도 계획 서명에 포함됩니다. inspect hook은 실제 접속 대상에서 같은 두 값을
반환해야 하며 hook adapter가 대조합니다. Go도 현재 등록 주소·SSH 포트로 다시
계산해 확인합니다. 기존 독립 CLI 계획처럼 이 범위가 없는 계획은 읽을 수 있지만
컨트롤러 승인·실행은 거부합니다. 승인 후 주소가 바뀌면 새 계획이 필요합니다.

실제 실행은 Go와 작업기 **양쪽**의 실행 설정과 별도 패치 승인, 등록 레시피가
모두 필요합니다. 승인은 인증된 관리자 ID에서 생성하며 요청 본문의 actor/engineer를
받지 않습니다. 실행 시 승인 계획·범위·만료·영수증 ID를 다시 확인합니다.

실패/통신 단절/종료 확인 불가 상태에서는 노드 잠금을 유지합니다. 컨트롤러의
독립 상태 파일에 기록하고 재시작 시 기존 자동 작업보다 먼저 잠금을 복원합니다.
별도 승인 복원 또는 관리자 상태 재확인에서 작업기의 검증 완료/복원 완료가
확인된 뒤에만 해제합니다. 원격 자식 작업도 전용 잠금·제한시간·종료 확인을
제공하는 레시피여야 하며 quiescent=false 상태에서는 새 적용/복원을 거부합니다.
실행 전에 중단돼 worker가 아직 승인 대기/승인 완료인 경우에는, 전역 worker 잠금
아래 원래 아티팩트·인벤토리·정책·quiescent 상태와 지정 검사를 재검증하는
읽기 전용 확인을 거칩니다. 변경 없음이 증명되면 기존 승인을 비우고 잠금을
해제합니다. 단순히 상태 문자열만 보고 미해결 작업을 해제하지 않습니다.

## API와 터미널랩 소비 계약

조회 API(기존 viewer 토큰 사용 가능):

- `GET /api/security-inspection`: 기존 schemaVersion=2 검사 결과 계약.
- `GET /api/security-patches/latest`, `GET /api/security-patches/{id}`:
  schemaVersion=1 패치 공개 뷰. 키·서명·백업 핸들·원본 명령을 제외합니다.
- `GET /api/security-patches`: 연결 상태·실행 활성화·감사 기록·중단 작업.

관리자와 기존 CSRF 정책이 필요한 API:

- `POST /api/security-patches/{id}/approval`:
  `{planHash,action:"apply"|"rollback",reason}`.
- `POST /api/security-patches/{id}/apply`, `/rollback`, `/reconcile`: `{planHash}`.

apply/rollback은 202로 접수하고 실제 진행 상태는 별도 조회합니다. 동일 작업의
중복 실행, 다른 미해결 작업이 남은 상태에서 새 패치 배치 실행, simulation 계획의
운영 실행을 거부합니다. 터미널랩과 커뮤니티는 조회 토큰으로 결과만 소비합니다.
이번 터미널랩 배포의 파일 reader는 유지되며, 운영 API 주소/토큰 연결 전환은
별도 운영 설정 작업입니다. 기본 설정으로 실제 연결이나 실행이 시작되지 않습니다.

기존 Daybreak JSON을 여러 프로세스가 같이 쓰지 않습니다. Go 컨트롤러 상태,
작업기 job/승인/키, 읽기용 검사 결과는 독립 소유자로 관리합니다.

## 검증

```text
go test -race ./internal/securitypatch
go test ./cmd/server -run 'SecurityPatch|APIAccess|Approval'
node --test integrations/security-worker/tests/*.test.mjs
```

테스트는 로컬 가짜 작업기·임시 파일·메모리 fixture를 사용합니다. 인증·승인자
위변조·기본 비활성·승인 만료·노드 범위 변경·영수증 결합·실패 잠금 유지·
재시작 잠금 복원·단일 writer·별도 복원 승인과 기존 인증 middleware를 확인합니다.
