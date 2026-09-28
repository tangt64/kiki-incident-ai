# KI2 ISO 통합 전 로컬 검증 결과

검증일: 2026-09-28. 범위는 **v0.1과 10노드 데모**이며, KIKI-OS ISO 생성이나 10대 VM 기동은 수행하지 않았다.

## 산출물

- 패키지: `dist/ki2/packages/x86_64/kiki-incident-ai-0.1.0-1.x86_64.ki2`
- SHA-256: `013cd0f49602d3419c65c9d7bb5addb54d5b802386a949c7d50724f552fd5843`
- KIKI-OS의 실제 `tools/ki2build.py`로 생성했다. 매니페스트에는 `systemd` 런타임 의존성이 기록됐다.
- 서버·CLI, Web UI, 서버 systemd 서비스, journal push 서비스·타이머, 실습용 장애 스크립트가 포함됐다. 바이너리와 스크립트의 실행 권한, 유닛과 Web 파일의 읽기 권한을 아카이브에서 확인했다.

## 통과한 로컬 시험

- `go test ./...`, `go vet ./...`, Bash 문법 검사
- 모의 gatewayd JSON Lines 조회와 원격 HTTP 제한 테스트
- 모의 KIKI 로컬 모델 `/v1/chat/completions` 호출과 검증된 과거 사례를 포함한 진단 요청 테스트
- Web/API의 토큰 요구, journal cursor 중복 제거
- 10노드 수집 후 정상 5대·장애 5대 표시와 Incident 5개 생성, 실제 `incident push` CLI 전송
- 진단, 승인 기록, 담당자의 수동 검증 피드백, 검증된 Incident 검색
- 서버 재시작 후 Incident 데이터 보존
- 브라우저에서 토큰 입력 뒤 10개 노드 카드와 상태 렌더링 확인
- 임시 인증서를 사용한 내부망 주소 HTTPS 바인드·인증서 검증·API 토큰 시험

## ISO 통합 전에 남은 실제 환경 검증

1. KIKI-OS 시험 VM에서 `ki2ctl` 설치·제거와 systemd 서비스/타이머 기동을 확인한다.
2. KIKI-OS의 실제 `journalctl` 출력이 중앙 서버에 도착하고 재전송 시 중복이 제거되는지 확인한다.
3. 중앙 서버를 별도 VM에 둘 때 TLS 프록시, 방화벽, 토큰 배포·회수, 데이터 디렉터리 권한을 확인한다.
4. KIKI 로컬 모델을 켠 VM에서 실제 추론 품질과 지연 시간을 확인한다. 현재는 모의 서버로 프로토콜만 검증했다.
5. 10대 VM의 이미지 부팅, 주소·quota, 역할 구성, 안전한 시연 서비스 실패·정리를 터미널 랩에서 검증한다.

현재 KIKI-OS `systemd-255.7-5.x86_64.ki2`에는 `systemd-journal-gatewayd`가 없다. 이 이미지에서는 journal push 타이머가 기본 데모 수집 경로다. gatewayd 연동 시험은 해당 실행 파일을 포함한 별도 이미지가 준비된 뒤 수행한다. 실제 명령 실행 엔진·자동 복구 검증·의미 검색은 이 v0.1 데모의 구현 범위 밖이며 ISO 포함 완료로 표시하지 않는다.
