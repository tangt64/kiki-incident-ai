<p align="center"><img src="web/logo.svg" width="96" height="96" alt="KIKI Incident AI"></p>

# KIKI OS Incident AI · v1.0.0-beta.5

**Local LLM 기반 Linux 노드 장애 진단·복구와 검증 지식 검색 플랫폼**

> 비공식 사전 검토본입니다. 정식 릴리스·장기 지원 버전이 아닙니다. 새 환경에서는 격리된 시험 노드로 먼저 확인하세요.

**공개 소스 · 비공식 사전 검토본**입니다. 2026-11-12 사용자 요청에 따라 Gitea와 GitHub를 공개합니다. 정식 릴리스·릴리스 태그를 발행하지 않습니다. [공개 범위와 이력 점검](docs/public-unofficial-20261112.md)을 확인하세요.

## 로그인 없이 체험하기

### 임시 데모 계정으로 기존 콘솔 둘러보기

[임시 데모 계정 발급](https://incident-ai.lab.terminal-lab.kr/trial.html)을 선택하면 비밀번호 없이 30분 동안 기존 콘솔을 사용할 수 있습니다. AI 에이전트, 노드 목록, 장애목록, 운영 기록 조회를 오가며 13가지 가상 장애를 체험합니다.

**웹 서비스 · HTTP 503**을 선택하고 **다음 단계**로 조사와 토론을 진행하세요. 감사 단계에서 **보류**하면 실행 이력이 생기지 않습니다. **처음부터** 다시 진행해 **모의 승인 후 실행**을 선택하면 복구·검증을 거쳐 장애가 종결됩니다. 장애목록의 **해결 완료**와 **운영 기록 조회**에서 결과를 확인할 수 있습니다.

운영 데이터와 분리된 시연입니다. 화면에 보이는 대화와 복구는 가상이며 SSH 명령이나 실제 Ansible 작업은 실행되지 않습니다. 관리자는 Simulation Demo 설정으로 임시 계정 발급도 함께 제어합니다.

[배포·검증 기록과 운영 화면 6장](docs/trial-rollout.md) · [체험 설정](docs/public-experience.md)

![임시 계정 발급부터 에이전트 토론과 모의 복구, 자동 종결까지](docs/images/trial/console-demo.gif)

[21초 GIF 원본](docs/images/trial/console-demo.gif) · [단계별 정지 화면](docs/trial-rollout.md)

### 요약 화면으로 체험하기

[로그인 화면](https://incident-ai.lab.terminal-lab.kr/)에서 계정 없이 30분 동안 둘러볼 수 있습니다. 처음 방문하면 로딩 창을 닫을 필요 없이 로그인 폼과 활성화된 체험 버튼이 표시됩니다.

- [Simulation Demo](https://incident-ai.lab.terminal-lab.kr/experience.html#simulation)에서 웹 서비스 중단, 메모리 급증, 디스크 공간 부족을 선택하세요. KIKI AI Office에서 감지부터 토론·작업 인계·복구·검증·자동 종결까지 가상 시나리오를 단계별로 재생합니다.
- [Live Demo](https://incident-ai.lab.terminal-lab.kr/experience.html#live)는 운영 노드의 사용률, 장애·보안 집계와 최근 활동 순서를 5초마다 조회합니다. 호스트명, 주소, 원본 로그와 대화 내용은 제공하지 않습니다.

두 모드 모두 SSH 접속, 실제 복구 실행, AI 질문과 운영 설정 변경을 허용하지 않습니다. 새 설치에서는 두 모드가 꺼져 있습니다. 관리자가 **사용자 관리 → 비로그인 공개 체험**에서 각각 켤 수 있습니다.

[체험 설정과 공개 범위](docs/public-experience.md) · [배포·검증 기록과 화면 4종](docs/public-demo-rollout.md) · [버전 이력](VERSIONS.md)

![KIKI AI Office에서 가상 웹 서비스 장애 대응을 토론하는 모습](docs/images/public-demo/simulation.png)

## 무중단 배포와 관제 API 성능

비공식 운영 빌드 `v1.0.0-beta.5-read-9f947a802c99`에서 저장 중에도 마지막으로 저장된 관제 요약을 읽을 수 있습니다. 서버 내부 Nginx를 경유해 같은 인증과 요청 간격으로 각 API를 변경 전후 30회씩 측정했습니다.

| 일반 운영 조회 | 변경 전 중앙값 | 변경 후 중앙값 | 변경 후 95백분위 |
|---|---:|---:|---:|
| 에이전트 상태 | 1,309.4 ms | 3.4 ms | 7.7 ms |
| 노드 관제 | 1,309.0 ms | 3.0 ms | 6.6 ms |

배포 중 Nginx가 첫 화면을 직접 제공하고, 임시 읽기 전용 서버가 세션을 확인하고 관제 스냅샷을 제공합니다. 쓰기 요청은 백엔드가 준비될 때까지 대기할 수 있습니다. 마지막 배포에서 외부 요청 632건과 Nginx 기록을 대조했고 502·499는 없었습니다.

[배포 절차와 롤백](docs/container.md#nginx와-podman-단일-인스턴스-교체) · [단계별 검증과 측정 원자료](docs/rollout-monitor-20261231.md) · [버전 이력](VERSIONS.md)

## KIKI AI Office

**상시 AI 감시 → 에이전트 협업 → 사무실**에서 토론 참여자와 작업 인계를 확인할 수 있습니다. GPU 부하로 추론이 대기 중인지, 승인된 복구 작업이 실행됐는지, 재검증을 통과했는지 구분해 표시합니다.

| 야간 관제실 · 기본 | 허큘리스 그린 |
| --- | --- |
| ![야간 관제실에서 감사 담당이 실행 담당에게 작업을 인계하는 모습](docs/office/night.png) | ![허큘리스 그린에서 같은 작업을 인계하는 모습](docs/office/hercules.png) |

두 화면은 동일한 예시 장애를 사용합니다. 화살표는 작업 인계를 뜻하며, 실제 실행과 복구 성공은 별도로 표시됩니다.

[테마 배포 및 검증 결과](docs/deployment-history.md#office-themes-a22c3b1b)

![GPU 고부하로 분석 순서를 기다리는 에이전트](docs/office/gpu.png)

- 처음 열면 **야간 관제실**이 표시됩니다. 기존에 선택한 업무 흐름·회의실·간소화 보기는 유지됩니다. **설정 → 에이전트 외형과 동작 → KIKI AI Office 테마**에서 허큘리스 그린으로 전환하면 사무실에만 녹색 픽셀과 주사선이 적용됩니다.
- 최근 발언자와 인계 대상을 우선해 최대 세 명이 무대에 등장합니다. 전체 역할은 아래 목록에서 확인할 수 있습니다. 말풍선이 길면 **전문**을 눌러 펼칩니다.
- 실제 작업 중에는 콘솔과 서버 랙이 반응합니다. 노드 잠금 대기·GPU 대기·연결 지연은 실행과 구분하며, 실패와 보안 알림은 두 테마 모두 빨간색으로 표시합니다. 저사양 모드와 기기의 동작 줄이기 설정에서는 이동 효과를 멈춥니다.
- **설정 → 에이전트 외형과 동작**에서 로봇형·픽셀아트형·추상형, 역할별 색상, 크기와 동작 속도를 설정합니다. 선택한 값은 현재 브라우저에 저장됩니다.
- 사용자 질문에 우선순위를 부여하고, 같은 장애의 반복 추론을 줄였습니다. 토론과 실제 복구는 별도 단계이며 기존 승인·검증 정책을 따릅니다.

[실행 요청 화면](docs/office/start.png) · [복구 확인 화면](docs/office/resolved.png) · [배포·검증 기록](docs/deployment-history.md#office-065388ce) · [버전 이력](VERSIONS.md)

주 개발 저장소: [git.vlab.dustbox.kr/dustbox/kiki-incident-ai](https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai)

메인 저장소와 GitHub의 기본 브랜치는 `main`입니다. 검증한 변경사항을 `main`에 통합했으며, 저장소 첫 화면에서 최신 README와 스크린샷을 확인할 수 있습니다.

기본 브랜치 변경은 정식 릴리스를 의미하지 않습니다. **비공식 상태**를 유지하며, 기존 `v1`의 마지막 커밋은 보관 태그 `archive/v1`로 유지합니다. 운영 자동 배포와 연결하지 않으며 [GitHub의 별도 검토본](https://github.com/tangt64/kiki-incident-ai)은 공개 비공식 검토본으로 제공합니다.

Gitea의 전체 브랜치·태그를 GitHub 저장소에 최초 복제했습니다. 공개 여부와 별개로 기존 이력은 보존합니다. 이후에는 같은 검증 커밋을 Gitea와 GitHub에 각각 푸시합니다. 자동 미러는 사용하지 않습니다. 개발과 배포 검증은 단일 브랜치 `main`에서 진행합니다.

systemd journal·메트릭·노드 상태를 근거로 장애를 조사하고, 승인된 대응을 실행·검증하며 해결 지식을 축적합니다. KIKI OS와 일반 Linux 노드가 중심입니다.

## 오토파일럿 미리보기

[버전별 변경 기록](VERSIONS.md) · [환경 분리 설정과 모바일 화면](docs/beta2/README.md) · [운영 배포 검증](docs/deployment-history.md)

같은 사용자 서비스에 섞인 운영·검증 로그를 분리합니다. 아래는 예시 데이터로 재현한 동작입니다. 운영 서비스는 정상 복귀를 확인해 종결하고 검증 장애는 별도로 추적합니다.

| 재평가 진행 | 정상 복귀 및 보류 |
| --- | --- |
| [![재평가 진행 화면](docs/beta2/preview-1120.png)](docs/beta2/preview-1120.png) | [![종결 및 보류 결과](docs/beta2/result-1120.png)](docs/beta2/result-1120.png) |

## 포함 기능

- 노드 등록, SSH·sudo 접속 설정과 로그 수집 상태 확인.
- Local LLM 질문·장애 진단, 실행 정책과 승인에 따른 지원 범위의 복구.
- 검증된 해결 사례의 버전 조회·수정·RAG 사용 제외·복원.
- 로컬 임베딩·Qdrant 색인과 출처를 반환하는 공통 의미 검색 API.
- 관리자·일반 사용자·검색 전용 토큰의 역할 구분.
- Local LLM 범용 탐색·진단과 정책으로 제한한 systemd 재시작·연속 재검증.
- 로그인·세션 상태, 사용자 검색·권한/활성 필터와 마지막 관리자 보호.
- 실제 OpenSCAP 원격 검사·규칙 상세·Incident 수집·같은 정책 재검사·검증 지식의 Qdrant 검색.
- 왼쪽 보안 검사 메뉴의 검사 현황·OpenSCAP·Daybreak·조치 및 재검사 이력.
- Daybreak 설치 OS 패키지 CVE·심각도·설치/수정 버전 조회와 근거 기반 에이전트 알림.

운영 검증 소스를 기준으로 선별한 코드이며, 앱 로고와 배포 안내는 이 검토본에서 추가했습니다. 모델 추가 학습 기능·운영 데이터·접속키·운영 배포 스크립트는 포함하지 않습니다. GitHub 백업에는 원본의 전체 브랜치·태그와 과거 Git 이력이 복제됩니다. 모든 장애의 자동 해결을 지원하지 않습니다.

## 빠른 시작

Go 1.25 이상의 환경에서 다음 명령을 실행합니다.

```sh
git clone --branch main https://github.com/tangt64/kiki-incident-ai.git
cd kiki-incident-ai
export INCIDENT_API_TOKEN="$(openssl rand -hex 32)"
export INCIDENT_ADDR=127.0.0.1:8088
export INCIDENT_REGISTER_LOCAL_NODE=false
go run ./cmd/server
```

브라우저에서 `http://127.0.0.1:8088/`을 열고 지정한 관리자 토큰으로 접속합니다. 사용자 관리에서 관리자 계정을 만들 수 있습니다. 기본 비밀번호는 없습니다. Windows PowerShell에서는 `export` 대신 `$env:변수명='값'`으로 설정합니다. 원격 journal·systemd 수집과 실제 조치는 Linux 노드가 필요합니다.

LLM은 설정 화면에서 OpenAI 호환 채팅 API 주소와 모델명을 지정합니다. `127.0.0.1`은 앱이 실행되는 서버 자신을 뜻합니다. 별도 호스트의 LLM은 앱에서 접근 가능한 주소나 SSH 터널을 사용하세요.

## 안내

- [비공식 배포 범위·검토 결과](docs/unofficial-release.md)
- [Museum 복구와 Qdrant 운영 검증](docs/museum-recovery-production-20261130.md)
- [운영 배포·검증 기록](docs/deployment-history.md)
- [상시 감시·에이전트 기능과 모델 호출 관리](docs/agent-inference.md)
- [삭제된 노드 로그 일괄 정리와 백업](docs/history-prune.md)
- [저장소 첫 화면 최종 확인·캡처](docs/repository-final-verification.md)
- [PC·모바일·RAG 화면 캡처](docs/screenshots/README.md)
- [main 통합·기본 브랜치 변경](docs/main-integration-20261101.md)
- [주 저장소와 비공식 브랜치의 관계](docs/source-repositories.md)
- [두 저장소 개별 푸시·버전 브랜치·복구](docs/git-mirror-recovery.md)
- [컨테이너 실행](docs/container.md) · [Nginx와 Podman 배포 전환 및 롤백](docs/container.md#nginx와-podman-단일-인스턴스-교체)
- [Qdrant·공통 검색·터미널랩 연결](docs/vector-knowledge.md)
- [관리자 RAG 지식 관리](docs/rag-administration.md)
- [로고](docs/branding.md)
- [OpenSCAP 로컬 통합·설정](docs/openscap-local.md)
- [SSH·실제 Qdrant 로컬 검증](docs/openscap-ssh-vector-local.md)
- [OpenSCAP 운영 배포](docs/openscap-production-20261104.md)
- [실패 3개 조치·재검사·RAG 검색](docs/openscap-remediation-20261105.md)
- [보안 검사 메뉴 운영 검증](docs/security-menu-production-20261105.md)
- [이번 저장소 반영 범위](docs/openscap-publish-20261105.md)
- [Daybreak CVE 구성·로컬 검사](docs/daybreak-cve.md)
- [실제 SSH 검사·에이전트 사전 검증](docs/daybreak-cve-ssh-20261105.md)
- [Daybreak CVE 운영 배포·검증](docs/daybreak-cve-production-20261105.md)
- [이번 Daybreak 저장소 반영 범위](docs/daybreak-cve-publish-20261105.md)
- [보안 안내](SECURITY.md)

라이선스는 Apache-2.0입니다. 외부 모델·패키지·도구에는 각각의 라이선스가 적용됩니다. 데이터는 기본적으로 JSON 파일에 저장하며 같은 파일을 여러 서버 프로세스가 동시에 쓰는 구성은 지원하지 않습니다.

## KIKI OS Incident AI 화면

운영 서버의 비로그인 화면입니다. RAG 검증 당시 화면과 모바일 캡처는 [전체 화면 캡처](docs/screenshots/README.md)를 참고하세요.

![KIKI OS Incident AI 로그인 화면](docs/screenshots/kikios-login-desktop-20261101.png)

## 2026-11-02 업데이트
공개 503과 프록시 장애가 함께 확인된 경우, 자동 복구 권한과 별개로 장애를 실패 상태 및 수동 조치 필요 사유로 보고하도록 보완했습니다. 승인·실행 범위는 확대하지 않습니다.
GitHub와 Gitea 비공개 저장소는 각각 관리하며 운영 비밀과 실행 환경은 포함하지 않습니다.

## 2026-11-05 보안 검사 화면

왼쪽 보안 검사 메뉴에서 결과·규칙 상세와 조치·재검사 이력을 확인합니다. 선택한 8개 규칙의 통과이며 전체 CIS/STIG 적합성을 뜻하지 않습니다. 실제 실패 3개 조치 후 검증 지식 3건을 저장하고 Qdrant 검색을 확인했습니다. 설정에는 연결·권한·검사 주기 관련 항목을 남겼습니다.

![보안 검사 메뉴와 검사 현황](docs/screenshots/security-overview-desktop-20261105.png)

촬영 시점의 운영 화면입니다. 노드별 검사 대상 범위와 판정은 다를 수 있으며, 미검사를 정상으로 표시하지 않습니다. [모바일·이력·이전 실패 화면과 원본 지문](docs/screenshots/README.md)을 함께 확인하세요. 아래는 2026-11-05 당시의 비공개 게시 기록이며, 현재 공개 상태는 2026-11-12 안내를 따릅니다. 기존 `v1` 이력과 비공식 상태를 유지하며, 같은 커밋을 두 원격 `main`에 각각 푸시합니다.

## 2026-11-05 Daybreak CVE·에이전트 알림

설치된 OS 패키지를 Trivy의 취약점 DB와 대조해 CVE 번호·공급자 심각도·설치/수정 버전을 표시합니다. 설정 점검과 별도 결과이며, DB 만료·검사 실패·미검사를 정상으로 바꾸지 않습니다. 주요 에이전트 대화에 우선 검토할 CVE와 제한 사유를 알리고 해당 노드의 상세로 연결합니다.

운영의 실제 SSH 검사·수동 재검사·결과 저장·PC/모바일 표시·알림 중복 방지를 검증했습니다. 대상 노드에서 패키지 496개와 CVE·패키지·설치 버전 조합 5,661건을 수집했습니다. 여러 설치 커널 버전의 중복이 포함되며 고유 CVE 수나 실제 악용 확정 수가 아닙니다. 상세는 심각도순 200행까지 보관합니다. 기존 SSH 수집 제한 항목 1개는 미검사로 표시합니다.

![운영 Daybreak CVE와 에이전트 알림](docs/screenshots/daybreak-cve-production-desktop-20261105.png)

신규 환경의 CVE 옵션은 기본 꺼짐이며 검사기·DB·권한을 먼저 준비해야 합니다. [설정 안내](docs/daybreak-cve.md), [운영 배포 기록](docs/daybreak-cve-production-20261105.md), [모바일 원본 캡처](docs/screenshots/README.md)를 참고하세요. 아래는 2026-11-05 당시의 비공개 게시 기록이며, 현재 공개 상태는 2026-11-12 안내를 따릅니다. 기존 `v1` 이력과 비공식 상태를 유지하며 정식 릴리스·릴리스 태그를 발행하지 않습니다.

## 2026-11-11 범용 복구·계정 화면 운영 검증

journal 조회 실패·권한 제한·부분 응답에서 자동 재시작을 차단하고, SSH 자격 증명이 바뀌어도 같은 자원의 실행 예산을 유지합니다. 관찰 실패·긴 공백 뒤에는 정상 연속성을 새로 확인하며, 화면 이력 200건과 별도로 미완료 자원을 추적합니다. Local LLM은 고정 도구와 허용된 조치 중에서 선택하며 임의 명령을 직접 실행하지 않습니다.

로그인·사용자 관리 11개 실제 흐름, PC·태블릿·모바일, 실제 LLM 응답과 기존 SSH·sudo·RAG 상태를 검증했습니다. 아이디 정규식의 최신 브라우저 호환성과 목록 재조회 중 입력 보존도 수정했습니다. 운영 설정은 유지했고 **새 범용 엔진의 주기 조사·자동 복구 실행은 꺼진 상태**입니다. 기존 오토파일럿과 새 범용 엔진의 정책은 구분됩니다. Kubernetes·OpenStack 제공자는 현재 자산 조회만 지원합니다.

[기능·배포·실패 및 복구 기록](docs/universal-accounts-production-20261111.md) · [로컬 경계 조건 회귀](docs/universal-regression-and-accounts-20261111.md) · [검증 JSON](docs/evidence/universal-accounts-production-20261111.json) · [원본 화면](docs/screenshots/README.md)

![운영 사용자 관리 모바일: 전용 시험 계정만 표시](docs/screenshots/universal-users-mobile-20261111.png)
