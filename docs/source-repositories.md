# 주 저장소와 비공식 검토 브랜치

## 저장소 역할

| 구분 | 주소 | 역할 |
| --- | --- | --- |
| 주 개발 저장소 | [git.vlab.dustbox.kr/dustbox/kiki-incident-ai](https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai) | 기존 개발 이력과 기준 저장소 |
| GitHub 검토본 | [tangt64/kiki-incident-ai](https://github.com/tangt64/kiki-incident-ai) | 비공개·비공식 검증본과 기록 공유 |

두 서버의 게시 브랜치는 `ai-refactor/unofficial-rag-20261101`이다. 주 서버의 기존 `main`·`v1`과 기본 브랜치는 유지한다. 이번 게시를 정식 릴리스나 주 저장소 이전으로 취급하지 않는다.

## 파일과 이력

GitHub 검토본은 민감한 과거 이력을 포함하지 않도록 별도 초기 커밋으로 시작했다. 주 서버의 검토 브랜치는 기존 `main`을 부모로 유지하면서 같은 검증본 파일을 반영한다. 따라서 두 서버의 커밋 ID는 다를 수 있으며 Git 파일 트리 ID가 같다는 것으로 파일 내용·경로·모드가 동일함을 확인한다.

원본 개발 작업 폴더의 `origin`은 계속 주 서버를 가리킨다. GitHub 게시용 별도 작업 폴더에는 GitHub 원격과 주 서버 원격이 각각 존재한다. 자동 양방향 동기화는 구성하지 않았다.

후속 변경도 검증 범위를 선별해 게시한다. 운영 데이터·인증키·미완성 변경·과거 개발 이력을 통째로 복사하지 않는다. 배포와 캡처 기록은 [배포 기록](deployment-history.md)과 [화면 캡처](screenshots/README.md)를 참고한다.
