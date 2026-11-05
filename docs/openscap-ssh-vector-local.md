# SSH 원격 OpenSCAP 검사와 실제 Qdrant RAG 로컬 검증

이 문서는 [OpenSCAP 로컬 통합](openscap-local.md)의 후속 시험 구성과 재현 방법을 설명합니다.
운영 서버·운영 노드·운영 Qdrant는 사용하지 않습니다. Git 커밋·푸시·배포도 포함하지 않습니다.

## 실제 시험 구성

서로 다른 컨테이너에 다음 프로세스를 실행합니다. 호스트 볼륨은 연결하지 않습니다.

| 구성 | 역할 |
| --- | --- |
| 앱·작업기 | Go API, Node.js 검사 작업기, SSH 클라이언트 |
| SSH 검사 대상 | 별도 호스트 이름·파일시스템, OpenSSH 서버, Python, OpenSCAP |
| 임베딩 | 실제 다국어 MiniLM 모델 추론, 384차원 벡터 생성 |
| Qdrant 1.15.5 | 전용 임시 컬렉션에 실제 벡터 저장·검색·삭제 |

검사 대상은 시험 때 생성한 전용 Ed25519 키만 허용합니다. 비밀번호·root 로그인·
포트 포워딩·TTY는 사용하지 않습니다. 공개 키의 강제 명령과 제한된 sudo 설정은
일회용 컨테이너 안에서만 설치합니다. `known_hosts`는 시험 대상의 호스트 공개 키를
직접 복사해 구성하며, SSH 호스트 키 검증을 끄지 않습니다.

검사 콘텐츠는 root 소유 비공개 경로에 두고, 실제 `sudo -n` 검사로 읽습니다.
단일 OVAL 파일 존재 규칙을 사용하므로 전체 CIS/STIG나 실제 VM 운영 환경의 적합성 검증은 아닙니다.

모델 다운로드 과정만 별도로 네트워크를 사용합니다. 검사·임베딩·DB는 이후 외부 라우팅이 없는
전용 내부망에서 실행합니다. Qdrant·앱의 호스트 공개 포트도 `127.0.0.1`에만 바인딩합니다.
추론 과정에서 외부 LLM이나 클라우드 임베딩 API를 호출하지 않습니다.

## 확인하는 시나리오

1. 실제 SSH 공개 키 인증 → `sudo -n` → OpenSCAP 실행 → 규칙 실패 → Incident 수집.
2. 같은 결과를 재수집해도 Incident 중복이 없고, 미검증 결과는 실제 RAG 색인·검색에서 제외.
3. 클라이언트의 호스트 키를 잘못된 키로 교체하면 검사·수집이 중단되고 기존 장애는 미해결 유지.
4. 격리 대상의 기준 파일을 복원한 뒤 같은 프로파일·콘텐츠로 SSH 재검사 통과.
5. 재검사만 통과한 상태에서는 여전히 RAG 제외. 엔지니어 해결 내용 확인 후에만 실제 모델로 임베딩.
6. Qdrant의 저장 벡터 수를 직접 확인하고, 공통 검색 API로 한국어 질문·노드 필터·출처 반환 확인.
7. 터미널랩의 Python·Node.js 클라이언트로 같은 검색 결과를 확인하고 검색 전용 토큰의 권한 검증.
8. 다시 파일을 제거해 실제 규칙 실패를 수집하면, Qdrant에 이전 벡터가 남아 있어도 즉시 검색 차단.
9. 증분 동기화 후 이전 벡터가 실제 Qdrant에서도 삭제되는지 확인.

## 재현

먼저 기존 안내에 따라 `bin/openscap-local/incident-server`와 기본 OpenSCAP 시험 이미지를 준비합니다.
추가로 `localhost/kiki-knowledge-embedding:0.1`, `docker.io/qdrant/qdrant:v1.15.5`가 필요합니다.
임베딩 이미지는 `packaging/vector/Containerfile.embedding`으로 빌드합니다.

```powershell
New-Item -ItemType Directory -Force bin/openscap-ssh-local/image
Copy-Item tests/openscap/Containerfile.ssh bin/openscap-ssh-local/image/Containerfile
Copy-Item integrations/security-worker/openscap_scan.py bin/openscap-ssh-local/image/openscap_scan.py
podman build --network=host -t localhost/kiki-openscap-ssh-local:20261104 bin/openscap-ssh-local/image
python scripts/openscap-ssh-vector-local.py --output bin/openscap-ssh-local/results
```

첫 모델 준비에는 다운로드 시간과 수백 MB의 저장 공간이 필요합니다.
스크립트는 임시 API 토큰·SSH 키·컬렉션을 생성하고, 종료 후 자신이 만든 컨테이너·모델 캐시 볼륨·내부망을 제거합니다.
시험 이미지는 재현을 위해 로컬에 남습니다. 검증 결과 JSON과 공개 키 인증 로그에는 비밀 키·토큰을 기록하지 않습니다.

### 이번 Windows/WSL 환경의 통신 문제 대응

이 컴퓨터에서는 공유 WSL 네트워크의 Rocky-9 firewalld가 새 Podman 브리지 통신을 막았고,
Windows↔WSL loopback 전달도 불안정했습니다. 기존 방화벽을 끄거나 WSL 전체를 재시작하지 않았습니다.

전용 시험망 `10.203.111.0/24`만 임시 trusted 소스로 등록하고, Podman VM의 systemd 네임스페이스에서
`--direct-container-api`로 내부 IP에 요청했습니다. 이는 Linux 로컬 시험 전용 HTTP 경로이며,
터미널랩 클라이언트의 원격 HTTP 금지 정책은 유지합니다. 두 클라이언트는 앱 컨테이너의 loopback API로 검증합니다.

```powershell
wsl -d Rocky-9 -u root -- firewall-cmd --zone=trusted --add-source=10.203.111.0/24
```

Podman VM 내부의 올바른 실행 네임스페이스에서:

```bash
cd /mnt/e/dev/kiki-incident-ai
python3 scripts/openscap-ssh-vector-local.py --output bin/openscap-ssh-local/results --subnet 10.203.111.0/24 --direct-container-api
```

종료 후 반드시 임시 소스 허용을 제거합니다.

```powershell
wsl -d Rocky-9 -u root -- firewall-cmd --zone=trusted --remove-source=10.203.111.0/24
```

일반 Windows 실행에서는 `--firewall-distro Rocky-9` 옵션으로 이번에 생성한 시험 CIDR의
임시 허용과 제거를 자동화할 수도 있습니다. 이미 사용 중인 대역에 이 예제를 적용하지 마세요.
이 옵션은 해당 로컬 WSL firewalld에만 해당하며 운영 서버 설정 방법이 아닙니다.

## 2026년 11월 4일 최종 결과

최종 실행 `bin/openscap-ssh-local/run-03/results.json`의 `passed`는 `true`입니다.
이번 실행에서 앞의 9단계가 모두 통과했습니다.

| 항목 | 실제 결과 |
| --- | --- |
| SSH 대상 | 별도 컨테이너 `kiki-scap-rag-77dcf16cf0-node`, 공개 키 인증 로그 확인 |
| 권한 상승 | 강제 명령의 `/usr/bin/sudo -n /usr/bin/python3 /opt/kiki/openscap_scan.py` 실행 |
| OpenSCAP | 실패 종료 코드 2 → 동일 정책 재검사 종료 코드 0 → 재실패 |
| Incident | 규칙별 동일 Incident 유지, 중복 수집 방지, 재실패 시 재개방 |
| 실제 Qdrant | 버전 1.15.5, 검증 지식 1건에서 벡터 2개 저장 |
| 실제 임베딩 | `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`, 384차원 |
| 한국어 검색 | 예상 Incident 반환, 점수 `0.42821878`, 버전·근거 발췌·출처 URL 포함 |
| 검색 경계 | 미검증·확인 전 pass 제외, 다른 노드 필터 결과 없음, 비인증 거부 |
| 터미널랩 호환 | 기존 Python·Node.js 검색 클라이언트 모두 통과 |
| 재실패 처리 | Qdrant 벡터가 남아 있는 상태에서 검색 즉시 제외, 이후 동기화로 벡터 0개 확인 |
| 정리 | 시험 컨테이너·임시 모델 볼륨·내부망 제거, 시험 CIDR 임시 허용 제거 |

초기 실행에서는 Windows↔WSL 연결과 시험망 방화벽 문제로 준비 단계가 지연됐습니다.
다음 실행은 실제 검색까지 통과했지만, 내부 IP의 HTTP URL을 터미널랩 클라이언트에 직접 넣어
기존 HTTPS 요구 정책에 의해 중단됐습니다. 클라이언트의 보안 정책을 변경하지 않고
앱 내부 loopback으로 호출하도록 시험 실행기를 수정한 뒤 전체 시나리오가 통과했습니다.

기존 XML 파서 테스트 4개도 통과했습니다. 이번에는 UI 코드를 변경하지 않았으며,
이전 데스크톱·모바일 화면 검증과 별도로 SSH·벡터 검색의 실제 통신 경로를 검증했습니다.
실제 VM 다수, 전체 보안 프로파일, 운영 데이터의 검색 품질과 장기 부하 시험은 이 결과의 범위에 포함하지 않습니다.

기계 판독용 [SSH·Qdrant 통합 결과](evidence/openscap-ssh-vector-local-20261104.json)를 함께 보관합니다.
