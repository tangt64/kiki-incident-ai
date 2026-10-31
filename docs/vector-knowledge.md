# Qdrant와 공통 지식 검색 API

검증된 실제 해결 사례를 가림·분할한 뒤 로컬 다국어 임베딩 모델과 Qdrant로 색인한다. 원본 Incident 저장소가 기준이며 Qdrant는 재생성 가능한 검색 색인이다. 미해결·미검증·실습 사례와 관리자 제외 사례는 검색 대상으로 사용하지 않는다.

## 구성

1. `config/knowledge.env.example`을 `.env.knowledge`로 복사한다.
2. Qdrant·임베딩 API 키에 서로 다른 20자 이상의 무작위 값을 설정한다.
3. 다음 명령을 실행한다. 모델은 처음에 내려받고 이후 캐시 볼륨을 사용한다.

```sh
podman compose --env-file .env.knowledge -f compose.vector.yml up -d --build
```

Qdrant는 `127.0.0.1:16333`, 임베딩은 `127.0.0.1:18081`에만 노출된다. 예제의 `INCIDENT_*` 변수를 앱 프로세스 또는 앱의 비공개 환경 파일에도 전달한다. Compose 변수 파일이 다른 프로세스에 자동 전달되지는 않는다. 브리지 네트워크에서 앱을 실행하면 컨테이너의 `127.0.0.1`은 자신이므로 별도 네트워크 구성이 필요하다.

기본 모델은 `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`, 차원은 384다. FastEmbed는 0.7.4, Qdrant는 v1.15.5다. 자동 동기화는 기본 60초다. 임베딩 내부 추론 배치는 `EMBEDDING_BATCH_SIZE`로 설정하며 기본 4, 허용 범위는 1~16이다. 모델·풀링·접두사·분할 규칙이 달라지면 리비전 변경과 재색인이 필요하다.

같은 작업 안에서 같은 가림 청크의 임베딩 결과를 재사용하지만 출처별 청크는 별도로 저장한다. 상태의 `embedded`는 새 청크 수, `embedding_inputs`는 실제 추론 입력 수, `reused_embeddings`는 재사용 수다. 새 내용이 많으면 메모리·추론 시간이 달라진다.

## 터미널랩 연결

Incident AI 관리 화면에서 지식 검색 전용 토큰을 발급하고 터미널랩 백엔드에 다음 변수를 지정한다. 브라우저 저장소에 토큰을 넣지 않는다. 터미널랩 사이트 코드는 자동 변경하지 않는다.

```text
INCIDENT_KNOWLEDGE_API_URL=https://incident-ai.example.test
INCIDENT_KNOWLEDGE_SEARCH_TOKEN=발급받은-검색-전용-토큰
```

Node.js 22 이상에서는 `integrations/terminal-lab/server/kiki-knowledge-search.js`의 `createKikiKnowledgeSearch`를, Python에서는 `integrations/terminal-lab/knowledge_client.py`의 `KnowledgeClient`를 사용한다. 호출 라우트에 터미널랩 자체 로그인·조회 권한을 먼저 적용한다. 검색 전용 토큰으로 관리 API를 호출할 수 없다.

공통 API는 `POST /api/v1/knowledge/search`이며 `query`, 선택적 `node`·`unit`, `limit`을 전달한다. 결과에는 유사도·가림 발췌·근거 ID가 포함된다. 필터는 권한 경계를 대신하지 않는다. 자세한 관리 절차는 [RAG 관리 안내](rag-administration.md)를 따른다.
