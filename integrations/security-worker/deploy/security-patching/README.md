# 수동 승인 보안 패치 작업기

포털의 기존 보안점검과 별도로 승인된 변경안의 순차 적용·검증·복원을 수행합니다.
포털은 `GET /api/admin/security-patching`만 제공하며 기존 관리자·`admin:monitor`
조회 권한을 그대로 사용합니다. 웹 요청으로 승인 키를 만들거나 명령을 실행하지 않습니다.

## 상태와 승인

1. 운영자가 신뢰하는 인벤토리 수집기로 현재 아티팩트·정책 해시를 수집합니다.
2. `plan`으로 정확한 현재/목표/복원 아티팩트, CVE, 재시작 영향, 점검 항목,
   인벤토리 지문과 검증된 실행 레시피 지문을 고정합니다. 이미지 태그는 허용하지
   않으며 digest가 필요합니다. RPM은 정확한 NEVRA 식별자를 사용합니다.
3. `show`에서 변경안을 검토한 뒤 `approve`가 15분 유효 Ed25519 서명을 발급합니다.
   승인 키 파일의 접근 권한이 승인 권한입니다. 포털 역할/입력값으로 대체하지 않습니다.
4. Linux 전용 `apply`가 전역 작업 잠금 아래 모든 대상의 사전 상태를 확인합니다.
   한 대상씩 백업 검증 → 적용 의도 저장 → 적용 → 버전·정책·건강 상태·지정 검사
   순으로 진행합니다. 실패 시 다음 대상으로 진행하지 않습니다.
5. 실패/완료 작업의 복원은 최신 상태를 다시 검토하고 `rollback-approve`로
   별도 승인합니다. 백업 검증 뒤 적용 역순으로 복원하고 기존 상태를 재확인합니다.
   변경/만료된 계획·승인, 바뀐 실행 파일·정책·인벤토리, 중복 실행은 거절합니다.

```text
node deploy/security-patching/cli.mjs init /private/patch-worker
node deploy/security-patching/cli.mjs inventory /private/patch-worker approved-catalog.json /private/recipe/driver.json
# 이미 수집한 변경안을 가져오는 경우:
node deploy/security-patching/cli.mjs plan /private/patch-worker approved-plan.json
node deploy/security-patching/cli.mjs show /private/patch-worker patch-EXAMPLE
node deploy/security-patching/cli.mjs approve /private/patch-worker patch-EXAMPLE OPERATOR REASON
node deploy/security-patching/cli.mjs apply /private/patch-worker patch-EXAMPLE /private/recipe/driver.json --execute-approved-operator-job
node deploy/security-patching/cli.mjs rollback-approve /private/patch-worker patch-EXAMPLE OPERATOR REASON
node deploy/security-patching/cli.mjs rollback /private/patch-worker patch-EXAMPLE /private/recipe/driver.json --execute-approved-operator-job
```

승인된 작업 JSON을 별도의 읽기 전용 공유 경로에 원자적으로 게시한 후
`SECURITY_PATCH_JOB_PATH`로 지정하면 관리자 패널에서 조회할 수 있습니다.
승인 개인키·레시피·원본 인벤토리는 포털 볼륨이나 공개 저장소에 넣지 않습니다.

## 실행 레시피 계약

`bundle-driver.mjs`는 사용자 명령을 조립하지 않습니다. 운영자가 미리 검토한
로컬 실행 파일과 여섯 hook(inspect, backup, apply, verify, checkBackup, rollback)의
SHA-256을 승인 계획에 묶습니다. executable은 절대 경로, hook은 같은 신뢰 디렉터리의
일반 `.mjs`/`.js`/`.py` 파일이어야 합니다. 인자는 JSON stdin으로 전달하며 shell=false,
제한 시간·출력 크기 제한을 적용합니다. 대상 ID와 rpm/container-image 종류도 제한합니다.

inspect는 `{resourceId,artifact,inventoryDigest,policy:{lab,exam,security},healthy,quiescent}`,
backup은 `{id,artifact,digest}`, verify/checkBackup은 JSON boolean을 반환합니다.
apply/rollback은 JSON 결과를 반환해야 합니다. 레시피는 원격 작업의 잠금·제한시간·
종료 확인과 실제 서비스/권한/정책 보존을 책임집니다. 다른 작업이 남아 있으면
quiescent를 false로 반환해야 합니다. 실패한 작업은 전역 worker-state에 남겨 다른
작업의 적용을 차단합니다. 중단/복원 실패 작업은 현재 상태에 대한 새 복원 승인이
필요합니다. 임의 SSH 명령이나 자동
OpenSCAP remediation은 제공하지 않습니다. 호스트 RPM 교체와 컨테이너 이미지 재배포는
환경별 레시피가 다르며, 승인 전 백업의 복원 가능성과 재시작 영향을 검증해야 합니다.

이번 구현은 작업 엔진·파일 저장소·서명 승인·운영자 CLI·검증된 hook 실행 경계와
포털 조회를 포함합니다. 운영 환경용 레시피/대상 등록, 실제 패치, 예약 실행,
OpenStack 업그레이드, 실제 랩 명령·생성·삭제, 운영 배포는 실행하지 않았습니다.
미리보기는 메모리 기반 simulation driver로만 동작하며 운영 승인으로 사용할 수 없습니다.

## 검증 및 커뮤니티 버전

`node --test tests/security-patching.test.mjs`로 승인 위변조·만료·재사용, 정책/대상
변경, 순차 처리, 백업/검증 실패 중단, 복원 별도 승인과 실제 hook 실행 경계를 검사합니다.
핵심 모듈은 특정 노드 주소·비밀·교육 데이터에 의존하지 않아 커뮤니티에도 동일하게
포함할 수 있습니다. 기존 공개판에는 결과 조회만 있으며 새 패치 작업기는 별도 업데이트
대상입니다. 공개 저장소 푸시와 실제 운영 적용은 이 로컬 작업에 포함하지 않습니다.
