# 컨테이너 실행

Linux 호스트에서 Podman 또는 Docker의 Compose 공급자를 사용한다. `Containerfile`은 소스에서 서버를 빌드하며 SSH·Ansible·OpenTofu 실행 도구를 포함한다. 컨테이너 빌드에는 외부 패키지 저장소 연결이 필요하다.

저장소 밖에서 관리할 비밀값을 `.env.container`에 준비하고 다른 사용자에게 읽기 권한을 주지 않는다.

```text
INCIDENT_API_TOKEN=충분히-긴-무작위-관리자-토큰
```

```sh
podman compose -f compose.container.yml up -d --build
```

앱은 호스트 네트워크의 `127.0.0.1:8088`에 바인딩하고 `incident-data` 볼륨에 원본을 저장한다. 외부 접속에는 별도의 HTTPS 역방향 프록시와 접근 정책을 구성한다. Windows·macOS에서는 Linux 가상 머신의 네트워크 경로도 확인해야 한다. `.env.container`와 데이터를 Git에 올리지 않는다.

검색 구성은 [Qdrant 안내](vector-knowledge.md)를 따른다. Compose 파일 두 개는 각각 실행하며 임베딩·Qdrant의 연결 변수도 앱의 `.env.container`에 전달해야 한다. 검색 서비스가 중단되더라도 원본 KB 조회는 가능하며 의미 검색 실패를 정상 응답으로 가장하지 않는다.

업데이트 전 데이터 볼륨·환경 파일·이전 이미지 식별자를 비공개 위치에 백업한다. 컨테이너 재생성은 데이터 삭제를 뜻하지 않는다. `down -v`는 데이터를 삭제할 수 있으므로 일반 업데이트에 사용하지 않는다.
