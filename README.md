<p align="center"><img src="web/brand/kikios-kiki-wordmark-v1.png" width="360" height="120" alt="KIKI · 키키 공통 로고"></p>

# KIKI OS Incident AI

**Local LLM 기반 Linux 노드 장애 진단·복구와 검증 지식 검색 플랫폼**

> 비공식 사전 검토본입니다. 정식 릴리스·장기 지원 버전이 아닙니다. 새 환경에서는 격리된 시험 노드로 먼저 확인하세요.

주 개발 저장소: [git.vlab.dustbox.kr/dustbox/kiki-incident-ai](https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai)

메인 저장소와 GitHub의 기본 브랜치는 `ai-refactor/unofficial-rag-20261101`입니다. 메인 저장소 첫 화면에서 이 검토본의 README와 스크린샷을 바로 확인할 수 있습니다.

기본 브랜치 변경은 정식 릴리스를 의미하지 않습니다. **비공식 상태**를 유지하며, 메인 저장소의 기존 `main`·`v1` 브랜치와 커밋은 그대로 보존합니다. 운영 자동 배포와 연결하지 않으며 [GitHub의 별도 검토본](https://github.com/tangt64/kiki-incident-ai)은 비공개 상태로 유지합니다.

Gitea의 전체 브랜치·태그를 GitHub 비공개 저장소에 최초 복제했습니다. 자동 동기화 워크플로는 구현했지만 GitHub 실행기에서 Gitea 연결이 실패해 비활성화했으며, 현재는 수동 동기화합니다. `main`은 향후 지속적인 릴리스 통합 기준이며, 확정된 버전마다 `v1`, `v2`, `v3` 브랜치를 보존합니다. 현재 `main`·`v1`의 커밋은 변경하지 않습니다.

Gitea의 전체 브랜치·태그를 GitHub 비공개 저장소에 최초 복제했습니다. 자동 동기화 워크플로는 구현했지만 GitHub 실행기에서 Gitea 연결이 실패해 비활성화했으며, 현재는 수동 동기화합니다. `main`은 향후 지속적인 릴리스 통합 기준이며, 확정된 버전마다 `v1`, `v2`, `v3` 브랜치를 보존합니다. 현재 `main`·`v1`의 커밋은 변경하지 않습니다.

systemd journal·메트릭·노드 상태를 근거로 장애를 조사하고, 승인된 대응을 실행·검증하며 해결 지식을 축적합니다. KIKI OS와 일반 Linux 노드가 중심입니다.

## 포함 기능

- 노드 등록, SSH·sudo 접속 설정과 로그 수집 상태 확인.
- Local LLM 질문·장애 진단, 실행 정책과 승인에 따른 지원 범위의 복구.
- 검증된 해결 사례의 버전 조회·수정·RAG 사용 제외·복원.
- 로컬 임베딩·Qdrant 색인과 출처를 반환하는 공통 의미 검색 API.
- 관리자·일반 사용자·검색 전용 토큰의 역할 구분.

운영 검증 소스를 기준으로 선별한 코드이며, 앱 로고와 배포 안내는 이 검토본에서 추가했습니다. 모델 추가 학습 기능·운영 데이터·접속키·운영 배포 스크립트는 포함하지 않습니다. GitHub 백업에는 원본의 전체 브랜치·태그와 과거 Git 이력이 복제됩니다. 모든 장애의 자동 해결을 지원하지 않습니다.

## 빠른 시작

Go 1.25 이상의 환경에서 다음 명령을 실행합니다.

```sh
git clone --branch ai-refactor/unofficial-rag-20261101 https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai.git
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
- [운영 배포·검증 기록](docs/deployment-history.md)
- [저장소 첫 화면 최종 확인·캡처](docs/repository-final-verification.md)
- [PC·모바일·RAG 화면 캡처](docs/screenshots/README.md)
- [주 저장소와 비공식 브랜치의 관계](docs/source-repositories.md)
- [단방향 자동 복제·버전 브랜치·복구](docs/git-mirror-recovery.md)
- [단방향 자동 복제·버전 브랜치·복구](docs/git-mirror-recovery.md)
- [컨테이너 실행](docs/container.md)
- [Qdrant·공통 검색·터미널랩 연결](docs/vector-knowledge.md)
- [관리자 RAG 지식 관리](docs/rag-administration.md)
- [로고](docs/branding.md)
- [보안 안내](SECURITY.md)

라이선스는 Apache-2.0입니다. 외부 모델·패키지·도구에는 각각의 라이선스가 적용됩니다. 데이터는 기본적으로 JSON 파일에 저장하며 같은 파일을 여러 서버 프로세스가 동시에 쓰는 구성은 지원하지 않습니다.

## KIKI OS Incident AI 화면

운영 서버의 비로그인 화면입니다. RAG 검증 당시 화면과 모바일 캡처는 [전체 화면 캡처](docs/screenshots/README.md)를 참고하세요.

![KIKI OS Incident AI 로그인 화면](docs/screenshots/kikios-login-desktop-20261101.png)
