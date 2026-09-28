# KIKI Incident AI

**운영 장애를 재사용 가능한 지식으로 전환합니다.**

KIKI Incident AI는 교육과 실무에서 함께 사용할 수 있는 오픈소스 지향 Incident/AIOps 플랫폼입니다. 현재 저장소는 **v0.1의 로컬 검증 단계**이며, 실제 KIKI-OS VM 설치와 운영 환경 검증은 남아 있습니다. 현재 개발 대상은 **KIKI-OS와 일반 Linux 노드**입니다. Kubernetes와 OpenStack 연결은 후속으로 미룹니다. Go로 작성한 CLI와 웹 API가 동일한 Incident 코어를 사용합니다.

`release/v1` 브랜치의 검증 범위와 남은 작업은 [릴리스 상태](docs/release-v1.md)에 정리했습니다.

## 실행 환경

- Go 1.22 이상
- 실제 journal 수집에는 systemd가 실행되는 Linux가 필요합니다. 로그 파일 업로드는 다른 환경에서도 사용할 수 있습니다.

## 빠른 시작

```bash
export INCIDENT_API_TOKEN='로컬에서_사용할_토큰'
go run ./cmd/server
```

브라우저에서 <http://127.0.0.1:8088/>을 열고 토큰을 입력한 뒤 로그 파일을 업로드합니다. API는 기본적으로 로컬 주소에서만 접속할 수 있습니다. 데이터는 `INCIDENT_DATA`를 지정하지 않으면 `data/incidents.json`에 저장됩니다.

로컬 실행을 먼저 시험하고 나중에 터미널 랩 내부망/VPN에 배포하는 절차는 [접근 설정](docs/local-and-vpn-access.md)에 정리했습니다. 로컬 주소 외 바인드는 TLS 인증서와 키가 있어야 시작됩니다.

systemd journal을 수집하는 예시는 다음과 같습니다.

```bash
journalctl -u nginx.service --since '1 hour ago' -o json --no-pager | go run ./cmd/incident collect --host node01 --source journal
go run ./cmd/incident list
go run ./cmd/incident diagnose <incident-id>
go run ./cmd/incident retrieve <incident-id>
go run ./cmd/incident approve <incident-id> engineer01
go run ./cmd/incident learn --engineer engineer01 --resolution 'nginx 설정 오류 수정' --verified <incident-id>
```

`journalctl`은 현재 사용자에게 읽기 권한이 있는 기록만 출력합니다. 파일을 수집하려면 `go run ./cmd/incident collect --host node01 server.log`를 사용합니다. 수집과 상관관계 분석을 한 번에 실행하려면 `go run ./cmd/incident investigate node01.log`를 사용합니다. CLI와 서버가 같은 기본 데이터 경로를 사용하도록 저장소 루트에서 실행하세요.

API로 로그 파일을 업로드하는 예시는 다음과 같습니다.

```bash
curl -X POST 'http://127.0.0.1:8088/api/collect?host=node01&source=upload' \
  -H "X-Incident-Token: $INCIDENT_API_TOKEN" \
  --data-binary @server.log
```

## systemd-journal-gatewayd에서 수집

gatewayd가 설치된 Linux에서 소켓을 시작하면 기본적으로 19531 포트로 journal을 제공합니다. 실제 운영에서는 journal 접근 범위와 네트워크 노출을 먼저 설정하세요.

```bash
sudo systemctl enable --now systemd-journal-gatewayd.socket
curl -H 'Accept: application/json' 'http://127.0.0.1:19531/entries?boot'
```

CLI에서 최근 기록을 가져오는 예시는 다음과 같습니다. `--unit`을 생략하면 유닛 필터 없이 수집합니다. 같은 journal 기록을 반복 수집해도 gatewayd의 cursor로 중복 저장을 막습니다.

```bash
go run ./cmd/incident collect-gatewayd --url http://127.0.0.1:19531 --unit nginx.service --limit 500
```

원격 서버는 **서버 IP 또는 DNS 이름과 gatewayd 포트**가 필요합니다. 예를 들어 `node01`의 주소가 `192.0.2.10`이라면 URL은 `https://192.0.2.10:19531` 형식입니다. CLI는 `--url`로 대상을 지정합니다. 원격 평문 HTTP는 기본적으로 거부하며, 격리된 실습망에서만 `--allow-http`를 명시해 사용할 수 있습니다.

웹의 **원격 journal** 화면에서 기존 서버나 외부 서버의 IP/DNS, 포트, 표시 이름을 직접 등록하고 수집 대상을 선택할 수 있습니다. 등록 목록은 기본적으로 `data/gatewayd-targets.json`에 저장됩니다. HTTPS가 기본이며, HTTP는 사설망·루프백 IP 실습 환경에서만 등록할 수 있습니다. 서버에 `systemd-journal-gatewayd`가 실행되고 Incident 서버에서 해당 주소로 접근 가능해야 실제 수집됩니다. 기존 파일 설정을 사용하려면 [설정 예시](config/gatewayd-targets.example.json)를 복사해 실제 주소로 바꾸고 `INCIDENT_GATEWAYD_TARGETS_FILE`을 지정하세요. 예시의 `192.0.2.10`은 문서용 주소입니다.

```bash
export INCIDENT_API_TOKEN='로컬에서_사용할_토큰'
export INCIDENT_GATEWAYD_TARGETS_FILE='./config/gatewayd-targets.json'
go run ./cmd/server
```

이후 **원격 journal 수집** 영역에서 대상 서버, 유닛, 최근 수집 건수를 지정할 수 있습니다. 웹 요청은 등록된 서버 ID만 선택하며 임의의 URL을 전달할 수 없습니다. 기존의 `INCIDENT_GATEWAYD_URL` 한 개 설정도 계속 지원합니다. 원격 HTTPS가 기본이며, 격리된 실습망에서 평문 HTTP를 쓰려면 해당 대상에 `"allow_http": true`를 명시해야 합니다. 현재 Collector에는 클라이언트 인증서나 인증 프록시 자격 증명을 전달하는 기능이 없으므로, 그런 환경은 추가 구현이 필요합니다. 로컬 JSON 저장소는 여러 프로세스의 동시 쓰기를 지원하지 않으므로 웹 서버 실행 중에는 웹 수집 기능을 사용하세요.

같은 화면의 **모의 장애 생성** 버튼은 선택한 노드를 기준으로 `demo-<호스트명>`에만 검증용 Incident를 만듭니다. Incident 화면에서 **진단 → 제안 승인 기록 → 모의 복구·검증** 순서로 진행합니다. 진단은 Local LLM이 설정되어 있으면 이를 사용하고, 연결할 수 없으면 모의 장애임을 명시하는 기본 진단을 표시합니다. 복구 단계에서는 정상 상태 근거와 검증 시각, 승인 담당자의 해결 피드백을 저장하고 Incident를 `resolved`로 전환합니다. 실제 VM이나 systemd 서비스는 변경하지 않습니다. 실제 VM에서 장애를 발생시키는 시연은 별도의 승인·실행 경로와 시연 전용 서비스로 진행합니다.

**모든 노드에 모의 장애 생성** 버튼은 주소가 등록된 노드 전체에 같은 검증 이벤트를 한 번에 만듭니다. 각 노드는 별도의 `demo-` Incident로 표시됩니다. 이미 열린 모의 Incident가 있으면 새 Incident를 중복 생성하지 않고 근거를 추가합니다. 개별 Incident의 진단·승인·모의 복구는 Incident 화면에서 진행합니다.

**노드 상태** 화면은 노드가 늘어나도 한눈에 훑을 수 있는 행 목록으로 표시합니다. 장애 노드가 먼저 나오고 빨간색으로 강조됩니다. 호스트명·IP 검색과 상태 필터로 대상을 좁힐 수 있습니다. 미해결 Incident도 빨간색 테두리와 제목으로 구분되며, 해결 입력란과 저장 버튼은 각각 독립된 줄에 배치됩니다.

**AI에게 묻기** 메뉴에서는 하나의 질문창으로 현재 노드 상태, 모의·실제 장애 구분, Incident 근거, 최근 점검, 복구 전에 확인할 항목 등을 Local LLM에 물을 수 있습니다. 서버는 질문할 때마다 저장된 운영 근거를 조회하고, 미해결 모의·비모의 노드 수를 정확히 집계해 전달합니다. 답변은 화면 안에서 대화 형태로 이어지며 새로고침 시 대화 내용은 남기지 않습니다. `INCIDENT_LLM_URL`이 설정되어 있어야 하고, 질문 기능은 읽기 전용으로 실제 명령이나 복구를 실행하지 않습니다. 예를 들어 “현재 모의 장애 노드는 몇 대인가요?”라고 물을 수 있습니다.

현재 `incident act`는 실제 실행 기능이 준비되지 않았음을 안내합니다. `approve`는 승인 사실만 기록하며 서버를 변경하지 않습니다. `incident verify --engineer 담당자 --result '수동 확인 결과' <incident-id>`는 담당자의 검증 기록을 저장하는 기능이며 자동 검증이 아닙니다. 진단은 근거가 부족한 상황에서 원인을 단정하지 않습니다. 관련 Incident 검색은 검증된 해결 사례의 호스트와 systemd 유닛을 비교합니다. `INCIDENT_LLM_URL`을 설정하면 검색된 사례와 증거를 KIKI 로컬 모델의 `/v1/chat/completions` API에 보내 진단을 보강합니다. 이는 키워드 기반 검색을 이용한 초기 RAG이며 의미 검색은 향후 작업입니다.

## Prometheus 노드 모니터링과 AI 점검

기존 Prometheus가 node_exporter를 수집 중이라면 서버에 주소를 설정합니다. 기본 `job` 이름은 `node`입니다. 원격 Prometheus는 HTTPS가 필요하며, 인증 토큰이 있으면 `INCIDENT_PROMETHEUS_TOKEN`으로 전달합니다.

```bash
export INCIDENT_PROMETHEUS_URL='http://127.0.0.1:9090'
export INCIDENT_PROMETHEUS_JOB='node'
go run ./cmd/server
```

노드 화면은 Prometheus의 `up`, 최근 5분 CPU 사용률, 메모리 사용률, 파일시스템 사용률을 읽습니다. Prometheus의 `instance` 호스트 부분이 등록한 노드의 호스트명 또는 IP/DNS 주소와 같아야 연결됩니다. **노드 점검**은 해당 노드의 메트릭과 저장된 Incident 근거를 요약합니다. `INCIDENT_LLM_URL`이 설정되어 모델 응답을 받으면 AI 분석을 표시하고, 그렇지 않으면 근거 기반 요약을 표시합니다. 메트릭 조회와 점검은 읽기 전용이며, 명령 실행 권한을 주지 않습니다. 노드 수동 등록만으로 node_exporter나 Prometheus 수집 설정이 만들어지지는 않습니다.

## 상시 AI 감시기

서버가 시작되면 자신의 호스트를 자동 등록하고 감시기를 실행합니다. 기본적으로 **1분마다** 등록되거나 로그에서 발견된 노드를 확인하고, Prometheus 메트릭·최근 30분 journal·서버 자신에 해당하는 노드의 `/proc` 메모리·부하·가동 시간과 실패한 systemd 유닛을 점검 기록으로 저장합니다. `up=0`, CPU·메모리·디스크 사용률 90% 이상, 실패한 systemd 유닛은 같은 호스트의 모니터링 Incident로 묶습니다. 모델이 설정된 경우 시작 시, 상태 변화 시, 또는 마지막 AI 분석에서 5분이 지났을 때 Local LLM 분석을 갱신합니다. 검증된 과거 해결 사례가 있으면 AI 입력에 함께 전달합니다. 나머지 주기에는 가장 최근 AI 분석의 생성 시각을 유지합니다. 웹의 **상시 AI 감시** 화면에서 마지막 점검, AI 연결 설정, 마지막 AI 성공·오류, 노드별 근거를 확인할 수 있습니다.

```bash
export INCIDENT_LLM_URL='http://127.0.0.1:8080/v1/chat/completions'
export INCIDENT_LLM_MODEL='kiki-ops'
export INCIDENT_AGENT_INTERVAL='1m'
export INCIDENT_AGENT_AI_INTERVAL='5m'
go run ./cmd/server
```

KIKI-OS KI2 서비스에는 같은 호스트의 `kiki-llama-server` 기본 주소를 설정했습니다. 일반 Linux에서는 실제 Local LLM 주소를 지정해야 AI 분석이 실행됩니다. 모델이나 Prometheus가 없으면 감시기 자체와 근거 저장은 계속 동작하지만, 화면에 **AI 미설정·오류·근거 부족**을 구분해 표시합니다. 로컬 systemd 점검은 서버와 같은 노드에만 적용됩니다. 호스트 별칭이 다르면 `INCIDENT_LOCAL_NODE_HOST`를 설정합니다. 원격 노드의 systemd 상세 점검에는 향후 읽기 전용 Agent가 필요합니다.

Windows에서 `llama serve -hf Qwen/Qwen3-4B-GGUF:Q4_K_M`을 `127.0.0.1:8080`으로 실행하고 Incident AI를 WSL2에서 실행할 때는 두 환경의 루프백 주소가 다릅니다. 모델을 모든 네트워크 인터페이스에 노출하지 않고, Windows의 WSL 전용 어댑터에만 전달할 수 있습니다. 아래의 `172.21.192.1`은 예시이므로 Windows `ipconfig`의 **vEthernet (WSL)** IPv4 주소로 바꿉니다.

```powershell
python scripts/windows-wsl-llm-relay.py --bind 172.21.192.1 --listen-port 18080 --target-port 8080
```

다른 WSL 터미널에서 루프백 전달기를 띄우고 Incident AI 서버를 실행합니다.

```bash
socat TCP-LISTEN:18080,bind=127.0.0.1,reuseaddr,fork TCP:172.21.192.1:18080
# 별도 터미널
export INCIDENT_LLM_URL='http://127.0.0.1:18080/v1/chat/completions'
export INCIDENT_LLM_MODEL='Qwen/Qwen3-4B-GGUF:Q4_K_M'
go run ./cmd/server
```

WSL 네트워크 주소는 재시작 후 바뀔 수 있습니다. Windows의 모델 API는 계속 `127.0.0.1:8080`에만 바인드하고, 전달기는 WSL 가상 어댑터에만 바인드합니다. `GET /api/agent/status`의 `last_ai_success`와 점검 기록의 `ai_used`를 확인해야 실제 모델 분석 성공을 확인할 수 있습니다.

자동 로컬 노드 등록을 끄려면 `INCIDENT_REGISTER_LOCAL_NODE=false`를 설정합니다. 10노드 모의 시험은 컨트롤러 호스트가 대상 수에 포함되지 않도록 이 옵션을 사용합니다.

점검 기록은 최근 1,000건까지 JSON 저장소에 보존됩니다. 서버 API의 `GET /api/agent/status`, `GET /api/inspections?host=node01`, `POST /api/agent/run`으로 상태와 결과를 확인하거나 즉시 점검할 수 있습니다. 상시 감시기는 조치 명령을 실행하지 않습니다.

현재는 Linux 노드 메트릭에 대한 첫 연동입니다. 다음 구현은 KIKI-OS와 일반 Linux 노드의 journal, systemd 상태, Prometheus 지표를 한곳에서 지속적으로 확인하고 AI 점검 근거로 저장하는 데 집중합니다. Kubernetes와 OpenStack 커넥터는 현재 개발 범위에 포함하지 않습니다.

## 터미널 랩 KIKI-OS 10노드 시연

KIKI-OS 디스크 이미지를 터미널 랩에 업로드한 뒤 10대의 journal을 수집하는 절차는 [터미널 랩 시연 계획](docs/terminal-lab-kiki-os-demo.md)에 정리했습니다. 예시 CSV의 주소를 실제 노드 IP로 바꾼 뒤 다음과 같이 gatewayd 대상 파일을 생성합니다.

```bash
python3 scripts/generate-gatewayd-targets.py config/terminal-lab-nodes.csv config/gatewayd-targets.json --scheme http
export INCIDENT_GATEWAYD_TARGETS_FILE=./config/gatewayd-targets.json
```

`--scheme http`는 격리된 실습 네트워크에서만 사용합니다. 이 설정만으로 10대가 자동 수집되지는 않으며, 현재 버전은 각 대상에 대해 수집 요청을 순서대로 실행해야 합니다.

KIKI-OS의 `.ki2` 패키지 빌드 절차는 [KI2 패키지 검증](docs/ki2-package.md), 실제 통과 항목과 남은 VM 검증은 [로컬 검증 결과](docs/ki2-local-validation.md)에 정리했습니다. ISO 통합 전 로컬 빌드와 수집 기능을 검증합니다.

## 개발 검증

```bash
go test ./...
go vet ./...
bash packaging/ki2/stage.sh
python3 scripts/smoke-local.py
python3 scripts/smoke-tls.py
```

현재 구현 범위는 [아키텍처 문서](docs/architecture.md)에, 주차별 목표와 완료 기준은 [개발 일정](docs/development-schedule.md)에 정리했습니다. 목표로 하는 전체 흐름은 **관측 → 상황 정보 수집 → 정규화·상관관계 분석 → Incident → 관련 지식 검색 → 진단 → Runbook → 승인 → 실행 → 검증 → 학습**입니다.
