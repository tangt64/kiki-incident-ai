# KIKI Incident AI

**Local LLM 기반 Linux 서버 장애 진단·복구 플랫폼**

공식 저장소: https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai

KIKI OS와 일반 Linux 서버의 journal 로그와 메트릭을 근거로 장애를 조사하고, 검토된 런북을 생성·실행·검증합니다. 운영 교육과 시험 환경의 장애 시연에도 사용할 수 있습니다.

> 초기 개발·검증 단계입니다. 자동 복구는 구현된 장애 유형과 실행 정책 범위에서 동작합니다. 모든 장애의 자율 해결을 지원하지 않습니다.

## 주요 기능

- 노드 등록·CSV 가져오기, 노드별 SSH 접속 설정과 수집 상태 확인
- journal·Prometheus 근거 기반 장애 조사와 Local LLM 질문
- 검사·조치·감사·실행 에이전트 활동과 대상 노드 표시
- Ansible·Shell·OpenTofu 대응 작업 생성, 승인·사전 점검·실행·검증 및 이력 조회
- KIKI Autopilot: 관찰·승인된 작업 실행·지원 범위의 자율 복구, 집중 복구 정책
- 검증된 해결 사례를 모으는 KB와 사례 검색 기반 초기 RAG
- 사용자 로그인, 관리자·일반 사용자 관리와 API 토큰 관리
- 실제 운영 화면 순환 보기와 전용 시험 장애 생성·복구 데모

현재 자동 복구의 중심은 systemd 서비스 장애입니다. OpenTofu 실행은 승인된 SSH 작업을 감싸는 방식이며, 범용 클라우드 리소스 관리 기능을 뜻하지 않습니다. 에이전트는 서버 내부 역할로 동작하며 노드마다 별도 AI 프로그램이 설치되는 구조는 아닙니다.

## 빠른 시작

Go 1.22 이상이 필요합니다. 실제 journal 수집과 원격 서비스 조치는 Linux/systemd 노드를 대상으로 합니다.

```sh
git clone https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai.git
cd kiki-incident-ai
export INCIDENT_API_TOKEN="$(openssl rand -hex 32)"
export INCIDENT_ADDR=127.0.0.1:8088
go run ./cmd/server
```

같은 PC에서 http://127.0.0.1:8088/ 을 열고 설정한 관리자 토큰으로 접속합니다. 설정의 사용자 관리에서 첫 관리자 계정을 생성하면 사용자 로그인으로 전환할 수 있습니다. 기본 계정·기본 비밀번호는 없습니다.

API는 인증을 요구하며 관리자 토큰은 서버 환경 변수에서 관리합니다. 서버를 종료하거나 재배포할 때 같은 토큰을 다시 사용할 수 있도록 비공개 환경 파일 또는 서비스 설정에 보관하세요. 브라우저가 아닌 터미널에서 환경 변수 값을 확인하되 다른 사람에게 공유하지 마세요.

### Local LLM 연결

설정에서 OpenAI 호환 채팅 API URL과 모델명을 저장하고 연결 테스트를 실행합니다. `127.0.0.1`은 앱 서버 자신의 주소입니다. 별도 LLM 서버를 쓰면 앱 서버에서 접근 가능한 주소 또는 SSH 터널의 로컬 포트를 지정하세요.

```sh
export INCIDENT_LLM_URL=http://127.0.0.1:8080/v1/chat/completions
export INCIDENT_LLM_MODEL=your-model
```

저장된 LLM 설정은 초기 환경 변수보다 우선합니다. 모델의 정확도·속도·메모리 요구량은 별도로 검증해야 합니다.

### 컨테이너

[Containerfile](Containerfile)과 [Compose 구성](compose.container.yml)을 제공합니다. Linux host network 구성이므로 환경에 맞게 확인하세요. [실행·데이터 이전·SSH 터널 안내](docs/container-deployment.md)를 참고하세요.

## 실행과 데이터 주의사항

- 원격 변경 실행은 기본적으로 꺼져 있습니다. 실제 실행에는 `INCIDENT_ANSIBLE_EXECUTION_ENABLED=true`, 등록 노드의 SSH 접속·호스트 키 확인과 필요한 sudo 권한이 있어야 합니다.
- 수동 실행·자동 실행·시험 데모의 승인 조건은 다릅니다. 생성된 코드를 검토하고 허용 노드·제외 서비스·동작 정책을 먼저 설정하세요.
- 실제 데모는 선택한 시험 노드에 전용 실패 서비스를 생성합니다. 운영 노드와 구분하여 사용하세요.
- 기본 데이터 저장은 SQLite가 아닌 JSON 파일과 압축 근거 보관입니다. 기본 경로는 `data/incidents.json`이며 `INCIDENT_DATA`로 변경합니다. 여러 서버 프로세스가 같은 파일을 동시에 쓰는 배포는 지원하지 않습니다.
- 사용자·토큰·SSH 접속 정보·운영 로그가 포함된 데이터와 백업은 비공개로 보호하세요. SSH 비밀번호 저장 파일도 비밀정보로 취급해야 합니다.
- 외부 공개는 HTTPS와 인증을 구성하세요. 자동 복구를 켜기 전에 시험 노드에서 실행 및 실제 상태 검증을 확인하세요.

## 문서

- [로그인과 사용자 관리](docs/user-accounts.md)
- [자율 복구 수준](docs/autonomy-levels.md)
- [실패 서비스 연결·CPU 조사·과거 장애 재검증](docs/observed-recovery.md)
- [집중 복구·카오스 데모](docs/burst-chaos-demo.md)
- [모니터링과 검증](docs/live-monitoring.md)
- [해결 지식과 에이전트](docs/knowledge-and-autopilot-agent.md)
- [로컬·내부망 접근](docs/local-and-vpn-access.md)

## 저장 공간 자동 정리

관리자는 **설정 → 저장 공간·보관 정책**에서 여유 공간 임계값, 완료 임시 작업과
성공 출력의 보관 기간을 설정할 수 있습니다. 공간 부족 시 허용된 항목만 정리하고,
임계 상태에서는 신규 설치·런북 실행을 보류합니다. 원본 근거·KB·감사 기록은 보존합니다.
등록 노드의 journal 정리는 별도 허용 목록과 정책을 설정해야 합니다.
[정리 범위와 제한](docs/storage-policy.md)을 확인하세요.

## 개발·기여

```sh
go test ./...
go vet ./...
node --test scripts/*.test.cjs
```

[기여 안내](CONTRIBUTING.md)와 [보안 안내](SECURITY.md)를 확인하세요.

## 라이선스

Apache License 2.0. [LICENSE](LICENSE)를 참고하세요. 과거 MIT로 배포된 코드의 기존 권리는 유지됩니다. 의존 도구·LLM 모델은 각자의 라이선스를 따릅니다.

KIKI·Terminal Lab 이름과 로고는 프로젝트 식별을 위한 브랜드입니다. 이 코드 라이선스가 공식 서비스로 오인시키는 이름·로고 사용을 허용하는 것은 아닙니다.
