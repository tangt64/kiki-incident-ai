# 저장소 첫 화면 최종 확인

2026-11-01 한국 시간에 메인 Git 서버와 GitHub 저장소의 첫 화면을 직접 열어 확인한 결과다. 이 문서 추가로 검사를 새로 수행했다는 의미는 아니며, 앞서 완료한 결과와 캡처를 보관한다.

## 검사 대상

- 메인 저장소: [git.vlab.dustbox.kr/dustbox/kiki-incident-ai](https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai), 확인 커밋 `66c6597`.
- GitHub: [tangt64/kiki-incident-ai](https://github.com/tangt64/kiki-incident-ai), 확인 커밋 `d66a1cd`.
- 두 저장소의 기본 브랜치: `ai-refactor/unofficial-rag-20261101`.

## 결과

| 항목 | 메인 저장소 | GitHub |
| --- | --- | --- |
| 최신 README·기본 브랜치 안내·비공식 표시 | 정상 | 정상 |
| KIKI OS 로고 이미지 로딩 | 정상 | 정상 |
| README의 로그인 화면 캡처 로딩 | 정상 | 정상 |
| README 별표 노출 서식 문제 | 수정 후 정상 | 수정 후 정상 |
| 파일 내용 일치 | 동일 파일 트리로 확인 | 동일 파일 트리로 확인 |

메인 서버의 `main`·`v1` 커밋은 각각 `8cbe357`·`73da7de`로 보존했다. GitHub 비공개 상태도 확인했다. 정식 릴리스·태그·운영 자동 배포로 전환하지 않았다.

GitHub의 비공개 이미지가 잠시 로딩 중인 상태를 관찰했으며, 로딩 완료 후 로고와 화면 캡처 모두 실제 이미지 크기가 0보다 큰 것을 확인했다. README의 굵게 표시 기호가 문자로 노출되는 문제는 양쪽 브랜치에서 서식을 정리한 뒤 재확인했다.

## 최종 화면

아래 캡처는 저장소 첫 화면에 렌더링된 README 이미지 영역이다. 기본 브랜치·비공식 문구·GitHub 비공개 상태는 별도의 화면 텍스트와 저장소 메타데이터로 확인했다. 개인정보·접속 정보는 포함하지 않았고 캡처 원본을 편집 없이 복사했다.

### 메인 저장소

![메인 저장소 README 화면 캡처 정상 로딩](screenshots/vlab-readme-final-20261101.png)

### GitHub

![GitHub README 화면 캡처 정상 로딩](screenshots/github-readme-final-20261101.png)

검사 대상 커밋·결과·캡처 크기·SHA-256은 [검증 요약](evidence/repository-final-20261101.json)에 기록했다. 본 문서와 이미지를 보관하는 후속 커밋은 위 검사 대상 커밋과 구분한다. 실제 노드 장애 발생·복구·LLM 재평가는 이번 확인 범위에 포함하지 않는다.
