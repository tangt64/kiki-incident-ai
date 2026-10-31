# KIKI OS 공통 브랜드

KIKI OS의 현재 설치기에서 사용하는 `KIKI · 키키` 워드마크를 공통 원본으로 사용한다. 이전에 새로 만든 파란색 K 로고는 이 원본으로 교체했다.

## 이름 구성

- 공통 제품군 브랜드: **KIKI OS**
- 이 플랫폼의 표시 이름: **KIKI OS Incident AI**
- 앱 왼쪽 상단: KIKI OS 캐릭터와 `KIKI OS`, 기능명 `Incident AI`
- 저장소·모듈·명령·환경 변수: 기존 `kiki-incident-ai`, `incident`, `INCIDENT_*` 유지

운영체제와 관리 도구를 구분하기 위해 기능명을 함께 쓴다. 다른 제품의 이름·저장소·배포 주소를 이번 변경에서 일괄 변경하지 않는다.

## 원본 자산

- 워드마크 PNG: [KIKI · 키키](../web/brand/kikios-kiki-wordmark-v1.png)
- 편집 가능한 원본 SVG: [워드마크 벡터](../web/brand/kikios-kiki-wordmark-v1.svg)
- 작은 화면 심벌: [캐릭터 심벌](../web/logo.svg)
- 브라우저 탭: [파비콘](../web/favicon.svg)

원본 경로는 KIKI OS 저장소의 `assets/brand/kikios-kiki-wordmark-v1.png`와 `.svg`다. PNG·SVG는 원본 바이트를 그대로 복사한다. 작은 심벌과 파비콘은 원본 SVG의 `mascot` 그룹만 별도 뷰포트에 표시하며 캐릭터의 모양·색상을 다시 그리거나 변경하지 않는다. PNG 워드마크는 글꼴 대체 없이 같은 모양을 보여 주므로 README에 사용한다.

| 원본 | SHA-256 |
| --- | --- |
| PNG | `bcbaa57611504f275a12c71fd53a2df7cf4020943620ce1163374531be373172` |
| SVG | `95db47ce17e8a898ff2720eb51d3ae5afaf48621aa81605b596afacc8fd49c52` |

캐릭터의 남색 `#071b43`·노란색 `#ffca16`을 유지한다. 앱의 파란색 조작 버튼과 장애 상태 색상은 기존 의미를 유지한다. 로고는 서버 상태 표시가 아니다. 비율을 유지해 축소하고 정사각형 틀에 맞추려고 워드마크 전체를 늘이거나 자르지 않는다.

로컬 작업본과 GitHub 비공식 검토본에 적용했다. 2026-11-01 운영 서버에도 배포했으며 [운영 배포·검증 기록](kikios-brand-production-deployment.md)에서 반영 범위와 실제 검사 결과를 확인할 수 있다.
