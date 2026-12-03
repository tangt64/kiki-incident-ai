# Daybreak 설치 패키지 CVE 검사

2026년 11월 5일 로컬 구현·검증 기록입니다. **운영 서버 배포·설정 변경·노드 설치·Git 커밋·푸시는 수행하지 않았습니다.**

후속 [실제 Rocky SSH 검사·에이전트 알림 검증](daybreak-cve-ssh-20261105.md)을 완료했습니다. 아래 로컬 패키지 목록 검증의 한계는 최초 시험 시점의 기록이며, 운영 앱 미배포 상태는 유지합니다.

## 기능과 사용 위치

**설정 → Daybreak 검사 주기·대상 설정**에서 설치 OS 패키지 CVE 검사를 켭니다. 초기값은 꺼짐이며 기존 상태 파일도 자동으로 켜지지 않습니다. 준비한 노드만 대상으로 선택한 뒤 Daybreak를 활성화합니다. 기존 결과에 CVE 검사가 없으면 다음 검사 대상으로 편입합니다. 도구·DB 준비 실패를 매분 무한 재시도하지 않고 기존 검사 주기를 적용합니다.

**보안 검사 → Daybreak → 노드 상세**에서 다음을 확인합니다.

- CVE 번호, 공급자 기준 심각도와 패키지명.
- 설치 버전과 수정 버전. RPM의 epoch·release 등 원문을 보존합니다.
- 수정판 제공 여부, 공급자 상태와 정보 출처.
- DB 기준 시각, OS, 검사기 버전, 설치 패키지 수와 심각도별 집계.
- CVE·패키지 검색, 심각도 필터와 페이지 이동.

`fixed`는 공급자가 수정판을 제공한다는 뜻이며 현재 노드에 설치됐다는 뜻이 아닙니다. 수정 버전이 없으면 **제공 정보 없음**으로 표시합니다. 심각도는 버전 문자열을 LLM이 추측해 부여하지 않습니다. 총 건수는 중복을 제거한 **CVE·패키지·설치 버전 조합 수**입니다. 같은 CVE가 여러 패키지에 적용되면 여러 행입니다.

설정 점검 발견 사항과 CVE는 별도로 저장합니다. 첫 발견·실패 및 결과 변화는 기존 협업 알림과 AI 질문 근거에 포함합니다. DB 날짜만 바뀐 경우는 같은 발견으로 중복 알림하지 않습니다. CVE 결과를 자동 패치·자동 복구 승인으로 사용하지 않습니다.

## CVE DB 갱신 주소 변경

검증 버전 Trivy 0.76.1은 기본적으로 `mirror.gcr.io/aquasec/trivy-db:2`를 먼저 사용하며, 재시도 가능한 오류에서는 `ghcr.io/aquasecurity/trivy-db:2`를 시도합니다. 검사 시에는 대상 노드의 `/var/cache/kiki-daybreak/trivy` 캐시를 읽습니다. CVE 번호의 NVD 링크는 개별 취약점 설명을 여는 용도입니다.

**설정 → Daybreak → CVE DB 저장소 변경**에서 사내 OCI 레지스트리 주소를 입력하고 `60-db-repository.conf`를 내려받습니다. 빈 입력으로 생성하면 기본 순서를 복원합니다. 파일을 대상 노드로 복사한 뒤 해당 파일이 있는 디렉터리에서 다음 명령을 실행합니다. 기존 갱신 서비스와 타이머를 그대로 사용할 수 있습니다.

```bash
sudo install -D -m 0644 60-db-repository.conf /etc/systemd/system/kiki-daybreak-cve-db.service.d/60-db-repository.conf
sudo systemctl daemon-reload
sudo systemctl start kiki-daybreak-cve-db.service
sudo journalctl -u kiki-daybreak-cve-db.service -n 30 --no-pager
```

별도 주소를 지정하면 Trivy는 그 저장소를 사용합니다. 기존 캐시가 최신이면 다운로드가 필요한 다음 갱신 시점에 새 주소를 사용합니다.

## 노드 준비

대상은 Linux이며 Python 3, 검토한 Trivy 실행 파일과 최신 로컬 DB가 필요합니다. 이번 검증 버전은 Trivy `0.76.1`입니다. 실행 파일은 `/usr/local/bin/trivy` 또는 `/usr/bin/trivy`, 전용 캐시는 `/var/cache/kiki-daybreak/trivy`를 사용합니다. 일반 계정은 고정된 읽기 전용 검사 명령을 실행할 권한이 필요합니다. 접속·sudo 설정은 기존 SSH 프로필을 따릅니다.

관리자가 실행 파일 출처·체크섬·소유권을 검토하고 DB를 미리 준비합니다. 다음은 관리자가 별도로 실행하는 DB 준비 예이며 Daybreak가 자동으로 실행하지 않습니다.

```sh
sudo /usr/local/bin/trivy --cache-dir /var/cache/kiki-daybreak/trivy image --download-db-only
```

폐쇄망에서는 검토한 DB를 반입하고 주기적으로 교체해야 합니다. 실행 파일·설정·DB 경로는 일반 사용자가 임의로 바꿀 수 없도록 관리합니다. 단순히 Trivy 전체에 광범위한 무암호 root 권한을 주는 방식은 피하고 기존 관리자 접근 정책에 맞춰 실행 권한을 검토하세요.

실제 검사는 고정 명령으로 `rootfs /`의 OS 패키지 목록을 분석합니다. `--scanners vuln --pkg-types os --list-all-pkgs --skip-db-update --offline-scan`을 지정합니다. 홈의 설정·무시 파일과 `TRIVY_*` 환경변수를 배제하고 `/proc`·`/sys`·장치·캐시·홈 등은 탐색에서 제외합니다. OS 패키지 DB 위치는 유지합니다. 패키지 설치·업데이트·제거는 수행하지 않으며 임시 보고서와 검사기 캐시를 사용할 수 있습니다.

노드 전체 점검 제한 시간은 CVE 사용 시 210초, Trivy 실행은 120초입니다. 기존 노드 작업 잠금을 공유해 동시에 서로 충돌하는 작업을 시작하지 않습니다. 실제 호스트의 패키지 수·디스크 성능에 따라 제한 시간 초과가 발생할 수 있습니다.

## 상태와 범위 제한

| 상태 | 의미 |
| --- | --- |
| 검사 완료 | OS와 설치 패키지 목록, DB를 확인해 CVE 대조를 마침. 0건도 전체 취약점 부재의 증명은 아님 |
| 꺼짐·미검사 | CVE 기능을 선택하지 않았거나 과거 기록에 결과 없음 |
| 검사기 미준비 | 고정 경로에 실행 가능한 Trivy 없음 |
| DB 갱신 필요 | DB 시각 없음·72시간 초과·비정상 미래 시각 |
| 지원 제한 | OS·패키지 목록을 확인하지 못했거나 지원 종료 OS. 지원 종료 시 발견 근거는 보존 |
| 검사 실패 | 권한·DB·보고서 오류 또는 시간 초과 |

오류·미검사·DB 만료를 정상으로 바꾸지 않습니다. 실패 시 이전 결과를 새 정상 결과로 재사용하지 않습니다. 보관 보고서는 최대 64MiB, 플랫폼 응답은 1MiB, 상세 CVE 행은 심각도순 최대 200개입니다. 전체 집계는 유지하고 잘림을 표시합니다. 검색·필터는 보관한 행에 적용합니다. 요약과 이력 API에서는 CVE 상세 배열을 제외하며 노드 상세 API에서 조회합니다.

언어 패키지·소스 빌드·설정 취약점·실제 악용 여부는 이번 CVE 범위가 아닙니다. 배포판의 공급자 판정과 백포트를 따르며 패키지 이름·버전만으로 실제 프로세스의 영향이나 공격 성공을 확정하지 않습니다. CVE 번호가 없는 별도 보안 권고는 CVE로 바꾸어 표시하지 않습니다. Rocky/RHEL의 실제 호스트와 장기·다수 노드 부하 검증은 후속 범위입니다.

## 로컬 검증

운영 서버에 접근하지 않고 공식 Alpine 3.22.0 minirootfs의 원본 설치 패키지 DB를 추출했습니다. 공식 체크섬을 검증한 Windows용 Trivy와 실제 취약점 DB로 대조했습니다. 이 환경의 WSL은 시작 오류, Podman은 연결 실패가 있어 Linux VM·SSH를 실제로 실행한 검증은 아닙니다.

| 검사 | 결과 |
| --- | --- |
| 실제 패키지 대조 | 16개 패키지, CVE·패키지 조합 111건 |
| 심각도 | CRITICAL 2, HIGH 19, MEDIUM 35, LOW 53, UNKNOWN 2 |
| 수정 버전 예 | libcrypto3·libssl3 설치 `3.5.0-r0`, 공급자 수정판 `3.5.6-r0` |
| Python 회귀 | 13개 통과: 미준비·만료·시간 초과·잘못된 응답·수정판 없음·지원 종료·중복·상한·고정 명령 |
| Go Daybreak 회귀 | 10개 통과: 기존 정책·워크플로, 실제 보고서 수집 어댑터→저장→API, 요약·권한·알림 |
| 실제 로컬 서버 UI | PC 1440×1000·모바일 390×844, 검색·필터·페이지·설정 저장·조회자 읽기/변경 금지 통과 |
| 브라우저 | 페이지 오류 0, CVE 관련 예기치 않은 콘솔 경고 0, 검사 실행 요청 0 |

격리 서버에는 실제 대조 결과를 넣되 Daybreak 자동 검사를 끈 상태에서 UI를 검증했습니다. OpenSCAP 작업기는 이 시험에서 준비하지 않아 해당 대상·이력 API의 503 응답 3건을 별도 기록했습니다. 이를 CVE 오류나 OpenSCAP 검사 성공으로 바꾸지 않았습니다. 임시 로컬 서버·상태·토큰은 시험 종료 시 정리합니다. 도구·DB 다운로드 캐시는 무시되는 로컬 `bin` 산출물에만 보관합니다.

[기계 판독용 검증 기록](evidence/daybreak-cve-local-20261105.json)에 출처·체크섬·원본 대조 결과와 UI 검증을 보관했습니다. 조회 권한은 기존 Daybreak 정책을 따릅니다. 관리자만 검사와 정책을 변경하고 조회자는 결과를 읽습니다.

재현 명령은 저장소 루트에서 실행합니다. 실제 다운로드·대조 스크립트는 Windows용이며 인터넷과 별도 출력 공간이 필요합니다.

```powershell
python scripts/daybreak-cve.test.py -v
python scripts/daybreak-cve-local.py --output bin/daybreak-cve-repro
$env:KIKI_DAYBREAK_REAL_RESULT = "$PWD/bin/daybreak-cve-repro/real-results.json"
go test -vet=off ./cmd/server -run 'TestDaybreak|TestSecurityQuestion' -timeout 90s
```

화면 검증용 `scripts/daybreak-cve.browser.cjs`는 실제 보고서 111건을 넣은 격리 서버의 회귀 시험입니다. Playwright·Chrome과 `KIKI_CVE_BASE`·`KIKI_CVE_TOKEN`·`KIKI_CVE_OUTPUT` 환경변수를 사용하며 운영 URL은 허용하지 않습니다. 현재 캡처는 별도의 로컬 시각화 산출물에 보관했습니다.

설계 근거는 [Trivy rootfs 검사](https://trivy.dev/docs/v0.61/guide/target/rootfs/), [rootfs 명령 옵션](https://trivy.dev/docs/latest/references/configuration/cli/trivy_rootfs/), [DB·폐쇄망 구성](https://trivy.dev/docs/v0.55/guide/advanced/air-gap/), [검증한 공식 릴리스](https://github.com/aquasecurity/trivy/releases/tag/v0.76.1)입니다.


이후 별도 요청으로 [운영 배포·실제 검사 검증](daybreak-cve-production-20261105.md)을 완료했습니다. 위의 운영 미배포 설명은 해당 사전 시험 시점의 기록입니다.

### 노드별 DB 적용 확인

설정 파일을 내려받은 뒤 대상 노드에 적용하고 Daybreak를 다시 검사합니다. 노드의 CVE 상세에서 갱신 유닛에 설정된 저장소, 마지막 갱신 작업 결과와 DB 기준 시각을 확인합니다. 캐시가 최신이면 갱신 작업이 성공해도 DB 기준 시각은 그대로입니다. 유닛 실행 이력이 없거나 조회 권한이 부족하면 확인 불가로 표시합니다.

정책 대상의 마지막 검사 결과를 기준으로 완료 대수를 집계합니다. 신규 노드나 주소가 바뀐 노드는 새 주소로 검사가 완료될 때까지 분모에만 포함합니다. 지원 종료 OS에서 실제로 발견한 취약점은 확인 건수에 포함하며 검사 범위 제한을 함께 표시합니다.

### 2026년 12월 3일 운영 검증

운영 이미지 `security-coverage-d87ec22b-20261203`에서 기존 노드 접속 설정, 컨테이너 실행 환경과 마운트, Daybreak 정책, OpenSCAP 대상 설정이 배포 전과 일치했습니다.

- 실제 등록 노드를 검사한 뒤 정책 대상 1대 중 완료 1대를 API와 화면에서 대조했습니다. 패키지 검사 결과는 **완료**였습니다. 패키지 검사 실패 시에도 조회한 DB 기준 시각을 보존합니다.
- 노드 유닛의 저장소, 갱신 작업 상태와 종료 시각, Trivy DB 기준 시각을 데스크톱과 모바일 운영 화면에서 확인했습니다.
- 같은 프로파일로 OpenSCAP을 재검사하고 결과를 수집했습니다. 통과 8건, 실패 0건, 오류 0건을 작업기 결과와 대조하고 현황·상세·이력에서 같은 검사를 확인했습니다.
- 임시 조회 토큰은 화면 검증 후 폐기했습니다.

#### 운영 화면 캡처

아래 이미지는 같은 운영 검사를 데스크톱(1440px)과 모바일(390px)에서 열어 캡처한 화면의 일부입니다. 공개본에는 검사 상태와 판정이 보이도록 하고, 노드 식별자·검사 ID·상세 시각·취약점 및 패키지 세부 정보는 잘라내거나 가렸습니다.

**Daybreak**에서 패키지 검사가 완료됐고 기본 Trivy 저장소의 DB 갱신 작업이 성공했음을 확인했습니다.

![데스크톱 Daybreak 상세에서 확인한 CVE 검사 완료와 DB 갱신 성공](screenshots/daybreak-public-desktop-20261203.png)

![모바일 Daybreak 상세에서 확인한 CVE 검사 완료와 DB 갱신 성공](screenshots/daybreak-public-mobile-20261203.png)

**OpenSCAP**에서는 같은 프로파일을 재검사한 결과가 두 화면 모두 규칙 8건 통과로 표시됐습니다.

![데스크톱 OpenSCAP 재검사 상세의 규칙 8건 통과](screenshots/openscap-public-desktop-20261203.png)

![모바일 OpenSCAP 재검사 상세의 규칙 8건 통과](screenshots/openscap-public-mobile-20261203.png)
