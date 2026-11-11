# 화면 캡처

2026-11-01 한국 시간의 검증 기록이다. 이미지마다 출처와 시점이 다르므로 아래 설명과 함께 확인한다. 기존 검사 결과와 새 비로그인 캡처의 범위를 혼동하지 않는다.

## KIKI OS 공통 브랜드 · PC

운영 서버의 현재 로그인 화면을 새 비로그인 Chrome 세션에서 1440×1000으로 캡처했다. 사용자 이름·비밀번호 입력은 비어 있고 실제 계정 정보는 사용하지 않았다.

![KIKI OS Incident AI 운영 로그인 화면 · PC](kikios-login-desktop-20261101.png)

## KIKI OS 공통 브랜드 · 모바일 메뉴

같은 비로그인 화면을 390×844로 바꾸고 메뉴를 연 상태다. 캐릭터·제품명·메뉴 간격·가로 넘침을 확인했다.

![KIKI OS Incident AI 운영 모바일 메뉴](kikios-login-mobile-menu-20261101.png)

## RAG 관리 운영 검증 당시 화면

RAG 관리 최초 운영 배포를 검증한 캡처로, KIKI OS 로고를 적용하기 전의 디자인이다. 현재 디자인을 보여 주는 이미지가 아니다. 임시 검증 계정을 사용했고 원본 지식 행·검색 결과는 캡처할 때 가렸다. 이 계정은 검사 후 삭제했다.

![RAG 관리 운영 검증 · 브랜딩 변경 전](rag-admin-before-brand-20261101.png)

스크린샷은 검토한 원본 파일을 그대로 복사했다. 해시·크기·출처와 새 캡처의 검증 결과는 [캡처 목록](../evidence/screenshots-20261101.json)에 보관한다. 기존 브라우저 탭을 사용할 수 없어 새 비로그인 Playwright·Chrome 세션으로 현재 화면을 캡처했으며 운영 데이터를 변경하지 않았다.

관련 기록: [RAG 운영 배포](../rag-production-deployment.md), [KIKI OS 브랜드 운영 배포](../kikios-brand-production-deployment.md), [전체 배포 기록](../deployment-history.md).

## 저장소 첫 화면 최종 확인 캡처

메인 Git 서버와 GitHub에서 실제로 렌더링된 README 이미지 영역은 [최종 확인 기록](../repository-final-verification.md)에서 비교할 수 있다.

## 두 번 푸시 운영 방식 최종 확인 캡처

2026-11-01에 메인 저장소와 GitHub README에서 비공식 문구와 개별 푸시 안내가 보이는 영역을 새로 캡처했다. 원본 JPEG 2장과 상세 결과는 [최종 확인 기록](../repository-final-verification.md#개별-두-번-푸시-운영-방식-최종-확인), 해시·크기는 [검증 자료](../evidence/two-push-final-20261101.json)에 보관한다. GitHub는 비공개 상태를 유지했다.

## main 통합 후 최종 확인 캡처

2026-11-01 main 통합 후 양쪽 README의 기본 브랜치 안내와 비공식 문구를 새로 캡처한 원본 JPEG 2장이다. [최종 확인 기록](../main-integration-20261101.md#최종-확인-결과와-스크린샷)과 [크기·SHA-256 자료](../evidence/main-integration-final-20261101.json)를 참고한다. 기존 v1과 GitHub 비공개·비공식 상태를 유지했다.

## 브랜치 삭제 후 최종 확인 캡처

2026-11-01 main과 v1만 남은 양쪽 브랜치 목록을 원본 JPEG 2장으로 캡처했다. [삭제 최종 확인 기록](../branch-deletion-final-20261101.md)과 [크기·SHA-256 자료](../evidence/branch-deletion-final-20261101.json)를 참고한다. Gitea에는 삭제 브랜치의 복원용 이력도 표시된다.

## 2026-11-04~05 OpenSCAP·보안 검사 운영 캡처

운영 사이트에서 촬영한 원본입니다. 비밀번호·토큰 원문은 없으며 노드명·검사·Incident 식별자가 포함됩니다. 캡처 당시의 상태와 과거 이력을 보여 줍니다. [파일 크기·해상도·SHA-256 목록](../evidence/openscap-security-screenshots-20261105.json), [메뉴 검증](../security-menu-production-20261105.md), [조치·검색 검증](../openscap-remediation-20261105.md)을 함께 확인하세요.

### 보안 검사 메뉴·현황

![운영 보안 검사 메뉴와 검사 현황](security-overview-desktop-20261105.png)

### 모바일

![운영 보안 검사 모바일](security-overview-mobile-20261105.png)

### 조치·재검사 이력

![실제 검사 작업 이력과 Daybreak 최근 이력](security-history-desktop-20261105.png)

과거 실패 작업은 빨간색 이력으로 남습니다. Daybreak의 과거 SSH 실패도 그대로 표시되며 OpenSCAP 재검사 통과와 구분합니다.

### 조치 이전 실패 3개

![11월 4일 OpenSCAP 실제 실패 규칙과 수집 결과](openscap-production-desktop-20261104.png)

이 화면은 보안 메뉴 분리 전의 역사적 캡처입니다. 이후 같은 정책 재검사 8개 pass와 RAG 검색 결과는 별도 증빙 JSON에 보관했습니다.

## 2026-11-05 Daybreak CVE 운영 캡처

실제 운영 HTTPS 화면에서 확인한 원본입니다. 검사 노드명·공개 CVE·설치 패키지 버전과 에이전트 근거가 포함되며 비밀번호·키·토큰 원문은 없습니다. [배포·검증 기록](../daybreak-cve-production-20261105.md), [파일 지문·해상도 목록](../evidence/daybreak-cve-screenshots-20261105.json)을 함께 확인하세요.

![실제 CVE와 주요 에이전트 알림](daybreak-cve-production-desktop-20261105.png)

![모바일 CVE·설치/수정 버전](daybreak-cve-production-mobile-20261105.png)

캡처의 5,661건은 CVE·패키지·설치 버전 조합이며 고유 CVE 수가 아닙니다. 과거 설치 커널의 결과를 포함합니다. 기존 SSH 수집 실패 항목도 그대로 표시합니다.

## 2026-11-11 로그인·사용자 관리 운영 원본

로그인은 잘못된 비밀번호의 안내·비밀번호 숨김을 확인한 의도적인 오류 상태다. 사용자 목록은 전용 시험 계정으로 필터링했다. 시험 계정은 검증 후 제거했다. [배포·실패 및 복구·검증 기록](../universal-accounts-production-20261111.md)과 [이미지 SHA-256](../evidence/universal-accounts-production-20261111.json)을 함께 확인한다.

![운영 로그인 오류 안내 시험](universal-login-desktop-20261111.png)

![운영 사용자 관리 모바일: 전용 시험 계정](universal-users-mobile-20261111.png)
