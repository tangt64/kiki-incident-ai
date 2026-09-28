# 터미널 랩 KIKI-OS 10노드 Incident 시연 계획

## 범위와 구성

이 문서는 **터미널 랩에 KIKI-OS 이미지를 올린 뒤** 격리된 실습 테넌트에서 실행할 계획이다. 현재 개발 PC에서 VM을 만들거나 장애를 발생시키는 절차가 아니다.

- KIKI-OS 10대: `kiki-node-01`(bootstrap), `kiki-node-02`(control), `kiki-node-03`~`10`(compute)
- Incident 서버 1대: 수집 대상 주소와 API 토큰을 보관하고 Web UI/API를 제공한다. 따라서 필요한 VM은 총 11대다. 터미널 랩의 기존 관리 VM을 재사용할 수 있으면 신규 VM은 10대다.
- 노드별 journal → `kiki-incident-push.timer` → Incident 서버 API/Web UI. gatewayd가 포함된 이미지를 별도로 준비한 경우에는 서버의 gatewayd collector도 사용할 수 있다.
- `kiki-agent`의 기존 인벤토리 보고 대상은 별도 InfraOps API다. 이 데모에서는 agent와 Incident API가 직접 연동된 것으로 표시하지 않는다.

## 이미지 업로드 전 확인

1. 터미널 랩 Glance가 부팅 가능한 **KIKI-OS 디스크 이미지(qcow2/raw 등)**인지 확인한다. 현재 확인된 KIKI-OS 산출물은 설치 ISO이며, ISO를 Glance에 등록하는 것만으로 자동 설치된 VM 디스크가 되지는 않는다.
2. KIKI-OS 이미지를 1대만 부팅하여 네트워크, SSH, systemd, `journalctl`을 확인한다. 현재 확인된 `systemd-255.7-5.x86_64.ki2`에는 gatewayd가 없어, 초기 데모는 journal push 경로를 사용한다. gatewayd 연동 시연은 해당 실행 파일을 이미지에 추가한 뒤 별도 검증한다.
3. 인스턴스 flavor, vCPU/RAM/디스크, IP 11개, 보안 그룹, 볼륨, 테넌트 quota를 확인한다. KIKI-OS의 기존 검증은 1~3 VM 범위이므로 10대 부팅과 역할별 동작은 별도 검증 대상이다.
4. gatewayd는 Incident 서버에서만 접근하도록 실습 네트워크/보안 그룹을 제한한다. 원격 HTTP를 쓰는 경우 `allow_http: true`는 격리된 실습망에서만 허용한다. 운영 환경에서는 TLS와 인증 프록시를 둔다.

## 배포 순서

1. 디스크 이미지 1대로 게이트 검증을 통과한다.
2. 같은 이미지를 사용해 KIKI-OS 10대를 생성하고, 실제 고정 IP 또는 DNS 이름을 기록한다. 역할 구성은 KIKI-OS 배포 절차에 따른다.
3. Incident 서버에 이 저장소를 배포하고 Go 1.22 이상을 준비한다. `INCIDENT_API_TOKEN`을 설정하고, 관리망 주소로 `INCIDENT_ADDR`을 지정한다. 외부 접근에는 TLS 프록시와 접근 제어를 둔다.
4. 각 노드에 `/etc/kiki-incident-ai/push.env`를 배치하고 `INCIDENT_SERVER_URL`, `INCIDENT_API_TOKEN`, `INCIDENT_NODE_HOST`를 설정한다. 실습망에서 HTTP를 쓸 때만 `INCIDENT_PUSH_ALLOW_HTTP=1`을 지정한다. 파일은 root 소유 `0600`으로 보관한다.
5. 노드에서 `systemctl enable --now kiki-incident-push.timer`를 실행한다. 먼저 한 노드에서 수동으로 `systemctl start kiki-incident-push.service`를 시험하고 중앙 Web에서 해당 호스트의 Incident를 확인한다.
6. gatewayd를 별도 포함한 이미지에서는 `config/terminal-lab-nodes.example.csv`를 실제 주소로 수정한 뒤 `scripts/generate-gatewayd-targets.py`로 대상 JSON을 생성하고, 중앙 서버에서 노드별 수집을 시험할 수 있다.
7. 전용 실습 노드에서 패키지에 포함된 `/usr/share/kiki-incident-ai/demo/kiki-demo-fault.sh`를 명시적으로 실행해 **시연 전용 transient systemd 서비스만** 실패시킨다. 실제 kubelet, containerd, 네트워크, 방화벽, `kiki-agent`는 중단하지 않는다. 10대 중 5대에 서로 다른 시나리오 이름을 부여하고 나머지 5대는 정상 기준군으로 둔다.
8. 재수집 후 Incident, 증거, 진단, 승인, 피드백을 Web/CLI에서 확인한다. 실패 서비스는 `reset-failed`로 정리하고, 담당자가 정상 상태를 검증한 뒤 Incident 피드백을 기록한다.

## 데이터 흐름과 시연 기준

| 단계 | 확인 결과 |
| --- | --- |
| 정상 기준 | 10대 각각 push timer 성공, 호스트명과 journal 시각 확인 |
| 장애 발생 | 5대의 `kiki-demo-fault-*.service` 실패 로그 확인 |
| 수집·상관관계 | 호스트/서비스별 Incident 생성, 정상 5대에는 신규 Incident 없음 |
| 진단·승인 | 증거를 읽고 Action Proposal을 검토·승인. 현재 제품의 실행 엔진은 아직 미구현이므로 자동 복구를 시연하지 않음 |
| 복구·학습 | 실습 서비스 실패 상태 정리, 수동 검증 후 피드백/Knowledge 기록 |

## 준비 파일

- `config/terminal-lab-nodes.example.csv`: 실제 서버 IP를 넣을 인벤토리 양식
- `scripts/generate-gatewayd-targets.py`: gatewayd 대상 JSON 생성 및 입력 검증
- `scripts/kiki-demo-fault.sh`: 실습 전용 systemd 실패/정리 스크립트

실제 KIKI-OS journal을 수집해 시연한다. VM이 준비되기 전 화면/API 흐름은 기존의 로그 파일 업로드 예제로 점검할 수 있다.
