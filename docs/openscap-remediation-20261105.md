# OpenSCAP 실패 3건 조치·재검사·검증 RAG 저장

2026년 11월 5일 한국 시간 기준입니다. 대상은 기존 등록 노드 `www.terminal-lab.kr`입니다.
앞선 [운영 배포 기록](openscap-production-20261104.md)의 실패 3건을 조치했습니다.

## 원인과 조치

| 항목 | 확인한 원인 | 실제 조치 |
| --- | --- | --- |
| rsyslog 설치 기준 | 패키지 미설치, 서비스 비활성 | rsyslog 설치, 설정 검사, 서비스 활성화, 실제 새 로그 수신 확인 |
| SSH root 로그인 금지 | 명시 설정이 없어 `without-password` 기본값으로 root 키 로그인 허용 | `PermitRootLogin no` 명시 후 구문·유효 설정 확인, sshd reload |
| SSH 빈 비밀번호 금지 | 실효 값은 이미 `no`였으나 명시 설정이 없어 기준 검사 실패 | `PermitEmptyPasswords no` 명시, 기존 금지 동작 유지 |

마지막 항목은 빈 비밀번호 계정이나 실제 무인증 접속이 확인됐다는 뜻이 아닙니다.
원인과 조치 내용도 이 차이를 구분해 검증 지식으로 저장했습니다.

## 기존 SSH 접속 유지

SSH 설정과 유효 값을 백업하고 10분 자동 복원 타이머를 먼저 준비했습니다.
기존 SSH 포트 7722, tang 계정의 공개 키·비밀번호 인증 설정과 sudo 경로는 유지했습니다.
`sshd -t`, 사용자별 `sshd -T` 확인 후 restart 대신 reload했습니다.
서로 독립적인 신규 tang SSH·sudo 세션 두 번이 통과했고 전용 OpenSCAP SSH 계정의 검사도 통과했습니다.
root 계정의 직접 SSH 로그인은 요청한 보안 기준에 맞게 금지됩니다.

재검사 통과와 새 접속을 확인한 뒤 자동 복원 타이머를 취소했습니다.
복원 예정 작업은 남아 있지 않으며 원본 백업은 대상 노드의 root 전용
`/var/backups/kiki-openscap/remediation-20261105`에 보존했습니다.

## rsyslog 초기 저널 처리

첫 설치 시 며칠 전부터의 저널을 재생하면서 기본 속도 제한에 걸렸습니다.
이 단계에서 새 시험 로그 수신이 확인되지 않아 SSH 설정은 먼저 원복했습니다.

기존 imjournal 커서를 백업하고 초기 실행에만 `IgnorePreviousMessages`를 사용해
현재 위치에서 새 로그 수집을 시작했습니다. 새 커서를 저장한 후 원래 rsyslog 설정과
기본 속도 제한을 복원했습니다. 복원된 설정에서도 `logger` 메시지가 `/var/log/messages`에
도착함을 재확인했습니다. journald 원본은 삭제하지 않았으며 과거 로그는 journald에 남아 있습니다.
과거 로그를 새 rsyslog 파일에 모두 재생하는 작업은 수행하지 않았습니다.

이 초기화 동작의 의미는 [rsyslog 공식 IgnorePreviousMessages 문서](https://docs.rsyslog.com/doc/reference/parameters/imjournal-ignorepreviousmessages.html)를 참고하세요.
rsyslog·journald 모두 active임을 확인한 뒤 SSH 보안 조치를 다시 적용했습니다.

## 실제 재검사와 RAG 검색

공식 Rocky 데이터스트림 기반의 동일한 8개 규칙·프로파일·콘텐츠 지문을 사용했습니다.
판정 기준을 완화하거나 규칙을 제외해 통과시킨 결과가 아닙니다.

| 검증 | 결과 |
| --- | --- |
| 실제 OpenSCAP 재검사 | 통과 8, 실패·오류·적용 불가·미검사 모두 0 |
| 기존 Incident 3건 | 같은 ID로 resolved 전환 |
| 해결 지식 저장 | 재검사 pass에 연결해 엔지니어 검증 3건 저장 |
| Qdrant 동기화 | 새 청크 15개 실제 임베딩·색인 |
| 규칙별 한국어 검색 | 노드·규칙 필터로 해당 새 지식 3건 모두 출처·버전과 함께 반환 |
| 일반 rsyslog 질문 | 서비스 규칙 필터 없이도 신규 rsyslog 해결 지식 반환 |
| 세 가지 일반 질문 | 규칙 필터 없이도 각각 새 해결 지식이 상위 5개 중 1위로 반환 |
| 운영 구성요소 | 앱·OpenSCAP 작업기·Qdrant·임베딩 모두 active |

재검사 ID는 `scan-a2db3f52ed6dc876e8ba73ee`입니다.

| 지식 | 기존 Incident | 버전 | 검색 유사도 |
| --- | --- | --- | --- |
| rsyslog 복구 | `inc-9077d81d0eb40abf` | 1 | 0.5969 |
| 빈 비밀번호 금지 명시 | `inc-452a495c34134c78` | 1 | 0.6399 |
| root 로그인 금지 | `inc-db3c75d38126738b` | 1 | 0.7043 |

유사도는 사용한 질문과 모델에 따른 검색 점수이며 보안 적합성 확률이 아닙니다.
실제 요청·검증 결과는 [기계 판독용 증빙](evidence/openscap-remediation-20261105.json)에 보관했습니다.
이번 작업은 노드 조치와 기존 운영 API 사용으로 수행했으며 애플리케이션 재배포·모델 학습·Git 커밋·푸시는 하지 않았습니다.
8개 선택 규칙의 통과이며 전체 CIS/STIG 적합성을 뜻하지 않습니다.
