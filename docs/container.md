# 컨테이너 실행

Linux 호스트에서 Podman 또는 Docker의 Compose 공급자를 사용한다. `Containerfile`은 소스에서 서버를 빌드하며 SSH·Ansible·OpenTofu 실행 도구를 포함한다. 컨테이너 빌드에는 외부 패키지 저장소 연결이 필요하다.

저장소 밖에서 관리할 비밀값을 `.env.container`에 준비하고 다른 사용자에게 읽기 권한을 주지 않는다.

```text
INCIDENT_API_TOKEN=충분히-긴-무작위-관리자-토큰
```

```sh
podman compose -f compose.container.yml up -d --build
```

앱은 호스트 네트워크의 `127.0.0.1:8088`에 바인딩하고 `incident-data` 볼륨에 원본을 저장한다. 외부 접속에는 별도의 HTTPS 역방향 프록시와 접근 정책을 구성한다. Windows·macOS에서는 Linux 가상 머신의 네트워크 경로도 확인해야 한다. `.env.container`와 데이터를 Git에 올리지 않는다.

검색 구성은 [Qdrant 안내](vector-knowledge.md)를 따른다. Compose 파일 두 개는 각각 실행하며 임베딩·Qdrant의 연결 변수도 앱의 `.env.container`에 전달해야 한다. 검색 서비스가 중단되더라도 원본 KB 조회는 가능하며 의미 검색 실패를 정상 응답으로 가장하지 않는다.

업데이트 전 데이터 볼륨·환경 파일·이전 이미지 식별자를 비공개 위치에 백업한다. 컨테이너 재생성은 데이터 삭제를 뜻하지 않는다. `down -v`는 데이터를 삭제할 수 있으므로 일반 업데이트에 사용하지 않는다.

## Nginx와 Podman 단일 인스턴스 교체

이 절차는 호스트 Nginx가 `127.0.0.1:8088`로 연결하고 systemd의 `kiki-incident-ai-container.service`가 단일 Podman 컨테이너를 관리하는 경우에 사용합니다. 다음 배포부터 [전환 도구](../scripts/kiki_rollout.py)를 사용하세요. 직접 `systemctl restart`를 실행하면 대기열을 거치지 않아 앱 시작 중 502가 발생할 수 있습니다.

동일한 데이터 볼륨에서 두 앱을 동시에 시작하면 시작 시 기록 정리와 작업 이력 복구가 겹칠 수 있습니다. 전환 도구는 기존 Nginx 요청을 먼저 처리하고, 새 요청은 루프백 소켓에 대기시킵니다. 앱을 교체한 뒤 상태 확인 주소, 관리자 세션, 발송 비활성화, 이미지 식별자, 마운트와 환경변수를 검증하고 대기 중인 연결을 전달합니다. 준비 검사가 실패하면 기존 서비스 파일을 복구한 뒤 이전 앱을 다시 시작합니다. 설정 파일을 수정하는 동안 다른 Nginx 또는 systemd 배포를 동시에 진행하지 마세요.

전환 중에는 Nginx가 기존 버전의 공개 정적 파일을 제공합니다. `GET /health`는 준비 대기 중 202와 `ready: false`를 반환합니다. 준비 완료는 200과 `status: ok`를 함께 확인하세요. 세션과 로그인 상태는 요청마다 인증 파일을 다시 읽습니다. 관제 상태·메시지·노드 조회는 `X-Kiki-Snapshot-At` 기준 최대 120초의 저장본을 제공하며, 토론 표시에는 갱신 대기 상태를 알립니다. 다른 요청은 연결 대기열을 사용합니다.

### 사용 방법

1. Linux에서 Nginx, Python 3.9 이상, systemd-socket-proxyd 및 Podman을 사용합니다. 이전 이미지를 보존하고, 데이터와 환경 파일을 백업합니다. 후보는 별도 태그로 빌드하고 운영 데이터·인증 정보 없이 격리된 환경에서 확인합니다. 데이터 호환성이 없는 마이그레이션에는 이 방법을 사용하지 않습니다.
2. 아래 명령으로 사전 점검합니다. `--check`는 서비스나 프록시를 재시작하지 않습니다. 현재 도구는 실제 발송이 꺼져 있고 별도 알림 설정 파일이 없는 운영 형태만 지원합니다. 발송 설정을 자동 변경하지 않습니다.
3. 검증된 후보 이미지 태그를 지정해 전환합니다. 실제 전환은 오토파일럿, 분석 대기열, Museum, SSH 등 작업 상태를 추가로 점검합니다. 작업 중이면 중단 사유를 확인하고 작업 종료 후 다시 실행합니다.

```sh
CGO_ENABLED=0 go build -trimpath -o incident-server ./cmd/server
sudo install -D -o root -g root -m 0755 incident-server /usr/local/libexec/kiki-handover-server
sudo install -D -o root -g root -m 0750 scripts/kiki_rollout.py /usr/local/sbin/kiki-incident-rollout
current=$(sudo podman inspect --format '{{.ImageName}}' kiki-incident-ai)
sudo /usr/local/sbin/kiki-incident-rollout --from-image "$current" --check
# 다음 명령은 실제 배포 시 검증을 마친 로컬 이미지 이름을 지정한 뒤 실행
sudo /usr/local/sbin/kiki-incident-rollout --from-image "$current" --to-image "${candidate:?검증한 후보 이미지 필요}"
```

설치 경로가 없을 때는 검토한 스크립트를 `sudo install -o root -g root -m 0750 scripts/kiki_rollout.py /usr/local/sbin/kiki-incident-rollout`으로 설치합니다. 전환 완료 후에는 외부 HTTPS 상태와 변경된 기능도 확인합니다. 이미지 롤백은 데이터 복원을 대신하지 않습니다.

### 범위와 한계

- 대기 시간은 기존 요청 종료와 앱 준비 시간에 따라 달라집니다. 기존 Nginx 작업자가 5초 이내에 종료되지 않으면 앱을 교체하지 않습니다. 새 앱은 재시작 명령 이후 35초를 기준으로 준비를 확인하고, 이전 앱 복구 시 40초를 기준으로 확인합니다.
- 대기열은 최대 2,048개 연결을 요청하며 실제 수용량은 커널과 Nginx 설정에 따라 낮아질 수 있습니다. 직접 8088 포트에 접근하는 클라이언트는 보호 대상에서 제외됩니다. 외부 프록시 또는 클라이언트의 제한 시간이 짧거나 이전 앱까지 복구되지 않으면 요청이 실패할 수 있습니다. 응답을 받지 못한 변경 요청은 이력을 확인하고 재시도하세요.
- 전환 명령은 종료될 때까지 유지하세요. 강제 종료나 서버 장애가 발생하면 Nginx 설정의 `proxy_pass`가 원래 주소인지, 8088의 앱과 이미지가 정상인지 확인하고 `nginx -t`를 통과한 뒤 Nginx를 다시 로드합니다.

### 격리 회귀 시험

[전환 시험](../tests/rollout_isolated.py)은 별도 네트워크 네임스페이스에서 임시 Nginx와 합성 데이터로 앱 바이너리를 실행합니다. 실제 운영 설정이나 비밀값을 전달하지 않습니다. 이전 방식의 의도된 502 재현 후, 진행 중인 미리보기 요청, 15초 기동 지연, 준비 실패에 따른 복귀, 작업 감지 시 취소를 확인합니다.

```sh
sudo unshare --net -- sh -ec 'ip link set lo up; exec python3 -IBu tests/rollout_isolated.py "$1"' sh ./incident-server
```

전환 도구는 단일 명시적 `server_name`, 기본 데이터 경로 `/data/incidents.json`, 토큰 파일 `/data/tokens.json`, 기본 사용자 파일과 컨테이너 UID/GID 10001을 전제로 합니다. 격리 시험은 임시 앱을 교체합니다. 운영 systemd와 외부 HTTPS 경로는 [별도 검증 기록](rollout-monitor-20261231.md)에서 확인하세요.
