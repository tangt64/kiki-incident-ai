# 자원 삭제 감사와 장애 종결

승인된 자율 정책에서 확장 점검이 활성화되어야 한다. `INCIDENT_LIFECYCLE_HOSTS`에 쉼표로 구분한 등록 호스트를 지정한다. 기본은 비활성이다. 전체 재평가가 끝날 때 15분 간격으로 확인한다. 삭제된 자원에는 접속하지 않고 등록된 관리 노드에서만 수집한다.

## 터미널랩과 OpenStack

`INCIDENT_TERMINAL_LAB_HOST`에 관리 노드 이름을 설정한다. 해당 노드의 기존 SSH 계정으로 사용자 journal 및 Podman의 terminal-lab-app에서 읽기 전용 조회를 수행한다. 터미널 세션 POST 요청의 HTTP 503, 같은 프로젝트와 사용자로 등록된 생성·삭제 작업, Keystone 프로젝트 ID, Nova 삭제 이벤트 및 종료 시각을 비교한다. 요청 식별자별 독립 장애를 만들어 사용자 서비스의 다른 장애를 보존한다. 최초 수집 시 이미 삭제된 경우 원래 실패 시각과 검증 시각을 함께 저장한다.

조회 범위는 최근 24시간의 삭제 작업 최대 20건, 세션 경로 로그 100건, 프로젝트별 삭제 목록 첫 100건이다. 자료 누락, 단순 404, 다른 사용자에 의한 삭제, 세대 불일치는 종결 근거로 쓰지 않는다. 관리 노드에는 앱의 기존 조회 권한이 필요하다.

## 다른 플랫폼의 파일 연동

별도 관리 호스트에서 Linux, Kubernetes, 컨테이너 수집기가 다음 세 JSON 배열을 각각 원자적으로 갱신한다. 기본 경로는 /etc/incident-ai/이며 각 파일은 root 소유, 그룹과 기타 사용자 쓰기 금지, 최대 1 MiB다. 이벤트는 처음 100건만 처리한다. 플랫폼 자체의 실시간 수집기는 별도로 연결해야 한다.

- events.json에는 Resource, Name, Failure, Request, FailedAt을 기록한다.
- audit.json에는 Resource, Action(delete), Result(success), Actor, AuditID, Requested, Completed를 기록한다.
- inventory.json에는 Resource, State, Observed, Deleted, DeleteEvent를 기록한다. 상태는 created, running, stopped, recreated, deleted, unknown을 구분한다.

Resource는 Provider(linux, kubernetes, container, openstack), Scope, UID, Generation을 가진 객체다. Kubernetes UID, 컨테이너 전체 ID, Linux 자산 ID와 설치 세대처럼 재생성 후 구분 가능한 값을 사용한다. 시각은 RFC 3339로 기록한다. 관측은 5분 이내여야 하며 장애 발생, 삭제 요청, 삭제, 완료, 관측 순서를 검증한다. 감사 기록과 인벤토리는 독립 출처에서 생성한다.

검증된 삭제는 의도된 삭제로 저장하고 실행 이력을 생성하지 않는다. 검증 피드백은 기존 지식 동기화 경로로 검색할 수 있다.

같은 사용자 서비스에 검증 Pod가 섞인 경우 [환경별 분리 기준](beta2/README.md)을 함께 확인한다.
