# OpenSCAP 실제 검사·Incident·RAG 로컬 통합

2026년 11월 4일 최초 로컬 구현·검증 기록입니다. 해당 로컬 시험에서는 운영 서버를 변경하지 않았습니다.
이후 사용자의 배포 요청으로 수행한 작업은 [운영 배포·실제 노드 검증 기록](openscap-production-20261104.md)에 별도로 정리했습니다.
기존 수동 승인 패치 기능과 별도로 연결됩니다.

## 연결된 흐름

왼쪽 **보안 검사 → OpenSCAP**에서 등록 대상을 선택합니다.

1. 작업기 카탈로그와 플랫폼 양쪽에 등록된 노드만 검사합니다.
2. Linux에서 실제 `oscap xccdf eval`을 실행하고 규칙 결과·설명·근거·조치 안내를 수집합니다.
3. 규칙별 실패는 Incident를 생성합니다. 동일 검사 재수집은 중복 생성하지 않습니다.
4. 동일 노드 등록 ID·프로파일·콘텐츠와 외부 검사 리소스 지문의 재검사 `pass`만 해결로 전환합니다.
5. 엔지니어가 해결 내용을 확인·저장하면 기존 공통 RAG 지식 원본에 포함됩니다.
6. 이후 실패·오류가 관측되면 해당 지식의 검색 자격이 해제됩니다.

실행 오류, 미검사, 알 수 없음, 선택 해제, 적용 불가, 결과에서 누락된 규칙은
실패를 해결로 바꾸지 않습니다. 삭제 후 재등록한 동명 노드에 이전 결과를 붙이지 않습니다.
24시간이 지난 결과는 신규 수집·지식 검증에 사용할 수 없습니다.

`oscap` 종료 코드 2는 규칙 실패를 포함한 정상 검사 완료로 처리합니다.
`--remediate`·자동 리소스 다운로드는 사용하지 않습니다. 검사와 복구는 별도 권한·승인 경로입니다.
검토한 콘텐츠가 요구하는 호스트 읽기 권한은 준비해야 하며, 읽을 수 없는 규칙을 정상으로 추정하지 않습니다.

## 대상 준비와 설정

작업기는 Linux의 지원되는 Node.js 24, 대상은 Python 3와 `/usr/bin/oscap`이 필요합니다.
콘텐츠는 대상 배포판·버전에 맞는 검토된 XCCDF/SCAP 자료를 사용합니다.
실제 `socket.gethostname()` 값과 카탈로그의 `expectedHostname`이 같아야 합니다.

지원 전송은 작업기와 같은 호스트의 `local`, 등록 컨테이너의 `podman`, 등록 서버의 `ssh`입니다.
원격·컨테이너 대상에는 `integrations/security-worker/openscap_scan.py`를
`/opt/kiki/openscap_scan.py`로 관리자가 설치하고 일반 사용자가 수정하지 못하게 해야 합니다.
이는 격리 시험 구성입니다. 운영의 전용 SSH 키에서는 아래 고정 카탈로그 가드를 사용합니다.
실행 파일·콘텐츠의 해시는 신뢰하는 설치 원본을 검토한 후 `sha256sum`으로 계산합니다.
바이너리 해시 확인은 배포판 패키지 서명 검증을 대신하지 않습니다.

카탈로그 예시는 [설정 예제](../config/openscap-catalog.example.json)를 참고하세요.
예제의 0으로 채운 해시는 실제 검토한 파일 해시로 교체해야 합니다.
외부 OVAL XML이 있다면 `resourceDigests`에 파일 이름과 SHA-256을 함께 등록합니다.
경로 이탈·미등록 외부 XML·DTD·엔티티 선언은 거부합니다. 외부 XML은 같은 디렉터리에 둡니다.

SSH는 등록된 키 파일과 `known_hosts`를 사용하며 비대화형·호스트 키 검증을 강제합니다.
비밀번호를 HTTP 요청에 넣거나 임의 명령을 지정할 수 없습니다.
`useSudo: true`는 고정 검사 명령 앞에 `sudo -n`을 사용합니다.
검토한 최소 sudo 정책이 없는 서버에서는 실패하며 비밀번호나 광범위한 sudo 허용을 자동 설정하지 않습니다.
기존 노드 SSH 암호 저장소를 이 작업기에 복사하는 기능은 포함하지 않습니다.

작업기 환경변수:

```text
SECURITY_WORKER_ROOT=/private/security-worker
SECURITY_WORKER_READ_TOKEN_FILE=/private/tokens/read
SECURITY_WORKER_CONTROL_TOKEN_FILE=/private/tokens/control
SECURITY_OPENSCAP_CATALOG_FILE=/private/openscap-catalog.json
SECURITY_INSPECTION_REPORT_PATH=/private/reports/security-inspection.json
SECURITY_WORKER_SCANNING_ENABLED=true
SECURITY_WORKER_EXECUTION_ENABLED=false
SECURITY_WORKER_PORT=8098
```

서로 다른 충분히 긴 읽기·제어 토큰을 소유자 전용 파일에 저장합니다.
카탈로그·SSH 개인 키·작업 상태 디렉터리도 다른 사용자가 읽거나 수정하지 못하게 합니다.
기존 [작업기 준비 안내](security-patching.md)의 승인 키 초기화가 필요한 구성은 그대로 따릅니다.
작업기는 `node integrations/security-worker/worker.mjs`로 실행합니다.

Go 서버 환경변수:

```text
INCIDENT_SECURITY_WORKER_URL=http://127.0.0.1:8098
INCIDENT_SECURITY_WORKER_READ_TOKEN_FILE=/private/tokens/read
INCIDENT_SECURITY_WORKER_CONTROL_TOKEN_FILE=/private/tokens/control
INCIDENT_SECURITY_PATCH_EXECUTION_ENABLED=false
```

작업기 URL은 서버 설정이며 브라우저가 지정하지 않습니다. 별도 컨테이너라면
실제 통신 경로와 기존 작업기의 loopback 제한을 먼저 검토해야 합니다.

## API와 상세 화면

| API | 용도 |
| --- | --- |
| `GET /api/security-inspection/targets` | 등록 검사 대상과 실행 활성 상태 |
| `POST /api/security-inspection/scans` | 관리자 검사 시작, 본문은 `nodeId`만 허용 |
| `GET /api/security-inspection/scans/{id}` | 상태·상세 규칙 결과 |
| `POST /api/security-inspection/scans/{id}/collect` | 완료 결과를 Incident로 수집, 본문 `{}` |
| `POST /api/security-inspection/knowledge` | 최신 재검사 pass에 연결된 엔지니어 검증 |

기존 API 인증·역할·쿠키 CSRF 검사를 사용합니다. 화면은 규칙 결과 필터, ID·제목 검색,
50개 단위 페이지, 상세 근거, Incident 링크, 검증 지식 저장 상태를 제공합니다.
새 검사 시작 시 이전 완료 표시를 즉시 지웁니다. 작업 상태는 서버에 보존하지만
화면 새로고침 후 이전 검사 목록을 탐색하는 UI는 아직 없습니다. 상세 조회 API를 사용할 수 있습니다.

## 규모와 자원 제한

`node1`~`node6` 전용 ID와 6개 보고서·패치 대상 제한을 제거했습니다.
등록 호스트 이름을 사용하고 검사 보고서·카탈로그·패치 계획은 각각 최대 10,000개 대상을 검증합니다.
자원 보호를 위해 작업기 동시 검사는 2개, 노드당 1개, 개별 검사 최대 600초,
규칙 최대 5,000개, 작업 이력·플랫폼 검사 바인딩은 각각 2,000개입니다.
플랫폼 자체의 기존 노드 등록 상한 100개는 이번 6대 제한 제거와 별개이며 유지합니다.
대규모 상시 검사 전에 이력 보관·정리와 저장 용량 정책을 추가해야 합니다.
검사 시작 때 기존 노드 작업 잠금을 확인하며, 비동기 검사 전 기간 동안 복구 작업 잠금을 유지하지는 않습니다.

## 로컬 재현

Windows에서 Podman Linux VM과 WSL Go가 준비된 환경을 사용했습니다.
격리 컨테이너에는 호스트 볼륨을 연결하지 않으며 HTTP 포트는 호스트의 `127.0.0.1`에만 게시합니다.

```powershell
wsl -d Rocky-9 -- bash -lc 'cd /mnt/e/dev/kiki-incident-ai && go build -o bin/openscap-local/incident-server ./cmd/server'
New-Item -ItemType Directory -Force bin/openscap-local/image
Copy-Item tests/openscap/Containerfile bin/openscap-local/image/Containerfile
Copy-Item integrations/security-worker/openscap_scan.py bin/openscap-local/image/openscap_scan.py
podman build --network=host -t localhost/kiki-openscap-local:20261104 bin/openscap-local/image
python -m unittest discover -s tests/openscap -p test_*.py
node --test integrations/security-worker/tests/*.test.mjs
python scripts/openscap-local-integration.py --output bin/openscap-local/results
```

브라우저 시험은 Playwright와 Chrome이 설치된 환경에서 아래처럼 실행합니다.
`NODE_PATH`에는 해당 환경에서 설치한 Playwright 패키지 경로를 설정합니다.
스크린샷 경로는 저장소 밖의 절대 경로를 지정합니다.

```powershell
python scripts/openscap-local-integration.py --output C:/Temp/kiki-openscap-qa --browser-script scripts/openscap-ui.browser.cjs
```

## 검증 결과와 범위

- Go: core·securitypatch·knowledge·server의 관련 집중 테스트 통과, Linux 서버 빌드 성공.
- Node.js: 기존 승인·패치 회귀 테스트 포함 36개 통과.
- Python: XML 파서의 결과 판정·중복·프로파일·DTD/엔티티 검사 4개 통과.
- 실제 OpenSCAP 1.3.7: 격리 Linux 컨테이너에서 OVAL 파일 존재 검사 실패(종료 2)
  → Incident 중복 없는 수집 → 테스트 기준 수정 → 같은 정책 재검사 통과(종료 0)
  → 동일 Incident 해결 → 엔지니어 검증 지식 저장 통과.
- 브라우저: 1440×1000·390×844에서 실제 검사, 상세·검색·필터·재검사·지식 저장 통과.
  페이지 오류·콘솔 경고 없음, 모바일 수평 넘침 없음. Browser 플러그인이 없어 Playwright/Chrome을 사용했습니다.
- 12개 노드 보고서 정규화와 12개 패치 대상 검증은 가상 실행기로 확인했습니다.

실제 검사는 일회용 노드 1대의 시험 규칙입니다. 12대 실서버 검사나 전체 CIS/STIG 적합성 검증을
수행한 결과가 아닙니다. 후속 시험에서는 별도 로컬 Linux 컨테이너를 SSH 대상으로 구성하고,
실제 임베딩·Qdrant 검색까지 검증했습니다. [SSH·Qdrant 후속 검증 기록](openscap-ssh-vector-local.md)을 참고하세요.
운영 원격 서버에는 접속하지 않았습니다.
시험 컨테이너는 종료 후 제거하며, 빌드 이미지와 시험 산출물은 로컬에 남습니다.

실행 옵션과 결과 형식은 [OpenSCAP 공식 매뉴얼](https://static.open-scap.org/openscap-1.4.1/oscap_user_manual.html)을 참고하세요.

## 운영 원격 실행 범위 고정

운영에서 검증한 `integrations/security-worker/openscap_guard.py`를 `/opt/kiki/openscap_scan.py`에, 실제 실행기 `openscap_scan.py`는 `/opt/kiki/openscap_scan_impl.py`에 설치합니다. 두 파일은 root 소유로 일반 사용자가 쓸 수 없어야 합니다. root 전용 `/opt/kiki/scap/catalog-target.json`에는 검토한 단일 대상 설정을 보관합니다. 가드는 표준 입력 설정 전체가 이 파일과 같은지 확인한 뒤 실행기를 호출합니다.

전용 키는 실제 작업기 출발 IP로 제한하고 `restrict,command="/usr/bin/sudo -n /usr/bin/python3 /opt/kiki/openscap_scan.py"`처럼 고정 명령을 사용합니다. sudoers도 이 명령만 허용합니다. 경로·소유권·IP·정책을 먼저 검토하고 기존 관리 SSH 세션을 유지한 채 시험하세요. 일반 sudo 전체 권한이나 임의 명령 실행 권한을 부여하는 예제가 아닙니다.

운영 배포·범위 변조 거부 검증은 [운영 기록](openscap-production-20261104.md), 조치와 실제 검색은 [재검사 기록](openscap-remediation-20261105.md)에 있습니다.
