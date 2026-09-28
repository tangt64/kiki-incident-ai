# KIKI-OS KI2 패키지와 ISO 통합 전 검증

KIKI-OS `ki2build.py`의 `copy` 레시피 형식에 맞춰 서버, CLI, Web 파일, systemd 유닛을 하나의 `.ki2`에 넣는다. 바이너리는 Linux x86_64용 정적 Go 빌드다. `systemd`는 런타임 의존성이다.

로컬 검증에서는 Go 테스트·vet, 10노드 API 통합 시험, KIKI-OS의 실제 `ki2build.py` 패키지 빌드, 아카이브 내부 실행 권한 확인, Web 화면 렌더링을 수행했다. 실제 KIKI-OS VM에서의 `ki2ctl` 설치, 타이머 구동, 네트워크/TLS 연결, KIKI 로컬 모델 실제 추론은 아직 검증 대상이다.

## 로컬 검증과 빌드

1. Linux/WSL2에서 `bash packaging/ki2/stage.sh`를 실행한다. 이 과정에서 Go 테스트와 vet을 먼저 수행한다. 이어 `python3 scripts/smoke-local.py`로 10노드 API 통합 시험을 실행한다.
2. KIKI-OS 레시피 카탈로그에 `packaging/ki2/recipe.yaml`의 항목을 추가한다. 로컬 빌드에서는 기존 카탈로그의 사본을 별도 디렉터리에 두고 레시피만 추가할 수 있다.
3. `python3 KIKI-OS/tools/ki2build.py --repo-root <이 저장소> --recipe-dir <합친 카탈로그> build --profile packaging/ki2/profile.yaml --only kiki-incident-ai --build-dir <Linux 파일시스템의 빌드 디렉터리> --packages-dir dist/ki2/packages`로 빌드한다. `--repo-root`와 `--recipe-dir`는 `build` 앞에 놓는다.
4. 생성된 `.ki2`의 파일 목록·모드·바이너리 실행·Web UI·10노드 수집·재시작 후 데이터 보존을 확인한다. 실제 KIKI-OS VM에서의 설치와 systemd 타이머 동작은 별도 검증이다. 이때까지 ISO 빌드는 실행하지 않는다.

이 저장소에는 `/etc/kiki-incident-ai/server.env`나 실제 gatewayd IP/토큰을 넣지 않는다. 설치 후 운영자가 주입한다. 서비스의 기본 바인드 주소는 `127.0.0.1:8088`이며 원격 UI 접근에는 TLS 프록시를 사용한다.

중앙 서버는 `INCIDENT_API_TOKEN`이 없으면 시작하지 않는다. 서버 VM의 `server.env`에 토큰과 필요시 `INCIDENT_ADDR`, `INCIDENT_LLM_URL`, `INCIDENT_LLM_MODEL`을 설정한다. KIKI-OS 로컬 모델이 같은 VM에서 실행될 때는 `INCIDENT_LLM_URL=http://127.0.0.1:8080/v1/chat/completions`, `INCIDENT_LLM_MODEL=kiki-ops`를 사용할 수 있다. 모델이 없으면 규칙 기반 진단으로 동작한다.

현재 KIKI-OS systemd 패키지에는 `systemd-journal-gatewayd`가 없다. 노드 VM에서는 `/etc/kiki-incident-ai/push.env`에 `INCIDENT_SERVER_URL`, `INCIDENT_API_TOKEN`, `INCIDENT_NODE_HOST`를 설정하고 `kiki-incident-push.timer`를 활성화한다. 이 타이머는 최근 journal을 중앙 API에 전송하며 cursor 중복 제거를 사용한다. 실습망의 HTTP를 명시적으로 허용할 때만 `INCIDENT_PUSH_ALLOW_HTTP=1`을 추가한다. 두 환경 파일은 root 소유 `0600`으로 관리한다.

`packaging/ki2/stage`는 생성물이다. 레시피의 `source.path`는 로컬 빌드를 위한 이 경로를 가리킨다. KIKI-OS 저장소에 정식 편입할 때는 이 파일들을 KIKI-OS의 `distro/sources/kiki-incident-ai`로 복사하고 레시피의 `source.path`를 그 경로로 바꾼다. 프로필에 패키지를 추가하는 일과 ISO 생성은 기능 검증 후에 진행한다.
