# 컨테이너 실행과 기존 서버 전환

## 포함된 구성

- `Containerfile`: Go 빌드 단계와 Debian 실행 단계. 일반 사용자 UID/GID 10001로 실행.
- 컨트롤러 도구: Ansible Core, OpenTofu 1.12.3, SSH/sshpass, Python, Shell.
- `compose.container.yml`: Linux host 네트워크, 읽기 전용 이미지, `/data` 영속 볼륨, `/tmp` 임시 실행 공간.
- `/data/incidents.json` 및 옆의 설정 파일에 노드·장애·작업·계정·토큰·LLM·정책 보존.
- `/data/gatewayd-targets.json`에 수집 대상, `/data/home/.ssh`에 확인한 서버 키 및 선택적으로 SSH 키 보존.

Podman·systemd는 대상 노드의 SSH를 통해 관리합니다. 컨트롤러 컨테이너에 호스트의 Podman 소켓이나 privileged 권한은 필요하지 않습니다. 대상 노드의 비대화형 sudo와 서버 키 등록은 기존과 같습니다.

OpenTofu 패키지 저장소 설정은 [공식 Debian 설치 안내](https://opentofu.org/docs/intro/install/deb/)를 따릅니다. `TOFU_VERSION` 빌드 인자로 버전을 변경할 수 있습니다.

## 새 인스턴스 실행: Linux Podman

저장소 루트에서 실행합니다.

```sh
cp packaging/container.env.example .env.container
chmod 600 .env.container
# 파일에 직접 INCIDENT_API_TOKEN을 지정합니다. 기존 서버와 별도 시험이면 다른 토큰 사용.
podman build --format docker -f Containerfile -t localhost/kiki-incident-ai:latest .
podman compose -f compose.container.yml up -d
curl --fail http://127.0.0.1:8088/health
```

Docker는 `docker build -f Containerfile ...`, `docker compose -f compose.container.yml up -d`로 같은 구성을 사용할 수 있습니다. Compose 제공 도구가 설치되어 있어야 합니다.

기존 서비스가 8088을 사용 중이면 시험용으로 Compose의 `INCIDENT_ADDR`를 `127.0.0.1:18094`로 바꾸고 해당 주소로 확인합니다. 하나의 데이터 디렉터리를 두 프로세스가 동시에 사용하지 마세요.

## 네트워크·터널·외부 페이지

Linux의 host 네트워크 모드이므로 기존 nginx/HAProxy가 연결하는 `127.0.0.1:8088`과 집 LLM SSH 터널 `127.0.0.1:18080`을 그대로 사용할 수 있습니다. 웹 화면에는 브라우저가 아닌 **앱 서버가 접근하는 LLM 주소**를 입력합니다.

```text
https://incident-ai.lab.terminal-lab.kr → 기존 프록시 → 127.0.0.1:8088 → 앱 컨테이너
앱 컨테이너 → 127.0.0.1:18080 → 기존 SSH 터널 → 집 LLM
앱 컨테이너 → 등록 노드 IP:SSH 포트
```

현재 기본 구성은 Linux 서버용입니다. Windows/macOS의 VM 기반 컨테이너에서는 host 네트워크와 localhost가 Linux 서버와 다를 수 있습니다.

브리지 네트워크에서 `0.0.0.0:8088`로 변경하려면 앱의 기존 TLS 요구사항에 따라 인증서·키를 읽기 전용으로 연결하고 `INCIDENT_TLS_CERT_FILE`, `INCIDENT_TLS_KEY_FILE`을 지정해야 합니다. 이 경우 프록시 upstream과 HEALTHCHECK도 HTTPS로 맞춥니다. TLS 요구사항을 해제하지 않았습니다.

## 기존 서버 데이터 이전

1. 새 이미지를 빌드하고 임시 포트·별도 볼륨에서 기동을 확인합니다.
2. 기존 서버의 데이터 디렉터리, 환경 파일, 서버 사용자 홈의 `.ssh`를 백업합니다. 환경 파일은 외부에 공유하지 않습니다.
3. 기존 `kiki-incident-ai` 서비스를 중지한 뒤 데이터 전체를 복사합니다. `incidents.json`만 복사하면 계정·토큰·SSH·설정 파일이 누락됩니다.
4. 기존 환경의 `INCIDENT_DATA`, `INCIDENT_*_FILE` 경로를 `/data`로 맞춥니다. 파일명을 유지하고 원래 경로와 새 경로를 대응시킵니다. Compose의 경로 설정이 env 파일보다 우선합니다.
5. 이전한 데이터와 `.ssh`는 컨테이너 사용자 UID/GID 10001에 읽기·쓰기 권한을 부여합니다. Rootless Podman의 호스트 바인드 디렉터리는 `podman unshare chown`으로 사용자 매핑에 맞춥니다. SELinux 호스트의 바인드 볼륨은 `:Z`를 사용합니다.
6. 기존 실행 허용 값과 LLM 설정을 유지한 `.env.container`로 기동합니다. 예제의 실행 허용 기본값은 `false`입니다.
7. 로그인·노드 목록·기존 작업·SSH 키 지문·LLM 연결을 확인한 후 전용 시험 노드에서 사전 점검을 수행합니다.
8. 롤백 시 컨테이너를 먼저 중지하고 백업과 기존 환경으로 서비스를 복원합니다. 기존 서비스와 컨테이너를 같은 데이터에 동시에 연결하지 않습니다.

이번 변경은 컨테이너 전환 준비입니다. 운영 서버의 실행 방식을 자동으로 교체하지 않습니다.
