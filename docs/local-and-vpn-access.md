# 로컬 실행과 내부망/VPN 접근

## 지금: 개발 PC에서 로컬 실행

WSL2 또는 Linux의 저장소 루트에서 서버를 실행한다. 기본 주소는 `127.0.0.1:8088`이므로 같은 PC의 브라우저에서만 열린다.

```bash
export INCIDENT_API_TOKEN='길고_무작위인_로컬_토큰'
export INCIDENT_ADDR=127.0.0.1:8088
go run ./cmd/server
```

브라우저에서 `http://127.0.0.1:8088/`을 열고 같은 토큰을 입력한다. `/health` 외의 Incident API는 조회·변경 모두 토큰을 요구한다. WSL2의 localhost 전달이 꺼진 환경에서는 Windows에서 WSL2 주소로 접속하거나 전달 설정을 별도로 확인한다. 이 단계에서는 방화벽·포트포워딩·공유기 설정을 변경하지 않는다.

## 나중: 터미널 랩 내부망/VPN 서버

서버 VM의 관리망 주소를 사용한다. `INCIDENT_ADDR=0.0.0.0:8443`처럼 로컬 주소 이외에 바인딩하려면 **TLS 인증서와 키가 필수**다. 인증서의 SAN에 실제 접속할 내부 DNS 이름 또는 IP가 있어야 하며, VPN 클라이언트가 발급 CA를 신뢰해야 한다.

`/etc/kiki-incident-ai/server.env` 예시:

```ini
INCIDENT_API_TOKEN=배포_시_생성한_무작위_토큰
INCIDENT_ADDR=0.0.0.0:8443
INCIDENT_TLS_CERT_FILE=/etc/kiki-incident-ai/tls.crt
```

TLS 개인 키는 `server.env`에 넣지 않는다. `DynamicUser`로 실행되는 서비스에 systemd credential로 전달한다. 다음 드롭인 예시는 KIKI-OS systemd 255 계열을 대상으로 하며 실제 VM에서 검증해야 한다.
이 방식의 키 전달과 `CREDENTIALS_DIRECTORY` 동작은 [systemd.exec 설명서](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)의 `LoadCredential=` 항목을 따른다.

```ini
# /etc/systemd/system/kiki-incident-ai.service.d/tls.conf
[Service]
LoadCredential=tls.key:/etc/kiki-incident-ai/tls.key
```

서버는 `CREDENTIALS_DIRECTORY/tls.key`를 자동으로 사용한다. `/etc/kiki-incident-ai/server.env`와 `tls.key`는 root 소유 `0600`, 인증서 파일은 필요한 읽기 권한으로 둔다. `systemctl daemon-reload` 후 서비스를 재시작하고 `https://내부-DNS:8443/health`에서 TLS 검증과 응답을 확인한다. 방화벽/보안 그룹은 VPN 또는 관리망 출발지에서 8443만 허용한다. 8088 평문 포트를 외부에 열지 않는다.

노드의 journal push `INCIDENT_SERVER_URL`은 `https://내부-DNS:8443`으로 설정한다. 노드도 같은 CA를 신뢰해야 한다. 현재 push CLI는 인증서 검증을 건너뛰는 옵션이 없다. 브라우저에서 자체 서명 인증서 경고를 우회하지 말고 신뢰할 수 있는 내부 CA 인증서를 준비한다.
