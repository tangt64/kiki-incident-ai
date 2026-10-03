# AI Festa 26 시연 준비와 통과 기준

전시 전 기능 동결일은 2026-10-04, 현장 리허설은 2026-10-05로 잡는다. 이 문서는 기능이 실제 KIKI-OS VM에서 검증됐다는 뜻이 아니다. 아래 증거가 확보된 기능만 현장 시연에 포함한다.

## 필수 시연 흐름

1. 시험 KIKI-OS VM 한 대에서 실제 journal이 중앙 Incident AI로 도착한다. 기본 경로는 `kiki-incident-push.timer`다. 현재 KIKI-OS 이미지에는 `systemd-journal-gatewayd`가 포함되지 않아 이를 기본 경로로 사용하지 않는다.
2. 노드 화면에서 수집 시각과 미해결 Incident를 확인한다.
3. KIKI-OS의 `kiki-llama-server`에 연결해 Incident를 진단하거나 **AI에게 묻기**에서 답변을 받는다. 화면의 `Local LLM 분석` 표시와 `GET /api/agent/status`의 `last_ai_success`를 확인한다. `Local LLM 미설정` 또는 `근거 기반 기본 진단`은 AI 성공으로 발표하지 않는다.
4. 운영자가 제안을 읽고 승인 기록을 남긴다. 이 단계는 명령 실행이 아니다.

## 시연 전용 Ansible Runbook

Incident 화면의 **장애 대응안 생성**에서 Ansible Playbook 또는 Shell script를 고를 수 있다. 서비스명과 journal의 장애 신호를 이용해 `kiki-demo-fault-*` 시연 서비스에는 실패 상태 정리안을 제시하고, 다른 systemd 서비스에는 상태·journal 조회만 포함한다. 생성된 시연용 Playbook은 화면에 표시된 지문과 등록 노드 inventory의 지문을 확인한 후 그 파일 자체로 Ansible 점검·실행할 수 있다. 담당자 승인과 성공한 동일 Playbook 점검이 필요하다. 생성된 셸 스크립트는 화면에서 검토하는 참고 자료이며 서버가 실행하지 않는다. OpenTofu 선택지는 현재 provider·리소스 ID·state 연결이 없음을 설명하며 실행 코드를 생성하지 않는다. 이 기능은 임의 장애를 AI가 자율 복구한다는 의미가 아니다.

`runbooks/kiki-demo-fault-clear.yml`은 `kiki-node-01`~`10`의 `kiki-demo-fault-{kubelet,containerd,network,firewall,agent}.service` 실패 상태만 정리한다. 이름은 실제 핵심 서비스를 뜻하지 않으며, 스크립트가 만든 시연 전용 transient 서비스다. `demo-` 접두어의 모의 Incident에는 Ansible을 실행하지 않는다.

Ansible Core가 설치된 격리된 컨트롤러에서 노드를 등록하면, 점검·실행 시 등록된 호스트명과 주소로 단일 대상 임시 inventory를 생성한다. 기본 연결 방식은 SSH다. 자격 증명은 inventory에 쓰지 않으며 전용 SSH 계정과 키를 별도로 준비한다. Rocky 로컬 시험에서만 등록 주소를 `127.0.0.1`로 하고 `INCIDENT_ANSIBLE_CONNECTION=local`을 설정할 수 있다. 원격 호스트의 `systemctl reset-failed`에 필요한 계정과 권한을 시연 환경에서 별도로 준비한다. 기본 KI2 systemd 서비스는 `DynamicUser`로 실행되므로, 그 서비스에 원격 SSH 실행 권한이 이미 있다고 가정하지 않는다.

실행 전 점검은 `ansible-playbook --syntax-check` 다음 `--check --diff --limit <Incident 호스트>`를 수행하고 결과를 Incident에 기록한다. `--check`는 실제 조치 결과를 보장하지 않는다. 이 Runbook은 점검 중 현재 서비스 상태를 읽고 실제 정리 작업을 건너뛴다.

실제 정리 실행은 기본적으로 비활성화되어 있다. 격리된 시험 VM에서만 `INCIDENT_ANSIBLE_EXECUTION_ENABLED=true`를 설정한다. 실행에는 진단된 Incident, 담당자 승인, 15분 이내에 성공한 동일 Runbook·inventory의 점검이 필요하다. 한 번 실행하면 다시 점검하기 전까지 재실행할 수 없다. 실행 종료 코드가 0이어도 Incident는 자동으로 해결 처리하지 않는다. 운영자가 서비스 상태와 새 journal을 확인한 뒤 검증 피드백을 기록한다.

## 10월 5일 통과 판정

- 필수 시연을 현장 장비에서 세 번 연속 재현한다.
- Local LLM의 실제 성공 시각과 답변을 확인한다.
- 시험 VM의 호스트명·journal 시각·Incident 근거가 일치한다.
- Ansible 실행 전 점검은 시연 VM에서 통과한 경우에만 라이브로 보여준다. 실제 정리 실행은 별도 검증이 끝난 경우에만 포함한다.
- 실패한 단계는 기능 목록에서 제외하고, 검증 날짜와 환경을 명시한 녹화·캡처로 대체한다.
