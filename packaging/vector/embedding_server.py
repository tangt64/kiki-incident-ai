"""로컬 다국어 임베딩 API. 모델 추론은 이 프로세스 안에서만 수행한다."""
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fastembed import TextEmbedding

MODEL = os.environ.get("EMBEDDING_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2")
KEY = os.environ.get("EMBEDDING_API_KEY", "")
if len(KEY) < 20:
    raise SystemExit("EMBEDDING_API_KEY는 20자 이상이어야 합니다")
try:
    BATCH_SIZE = int(os.environ.get("EMBEDDING_BATCH_SIZE", "4"))
except ValueError:
    raise SystemExit("EMBEDDING_BATCH_SIZE는 1..16 정수여야 합니다")
if not 1 <= BATCH_SIZE <= 16:
    raise SystemExit("EMBEDDING_BATCH_SIZE는 1..16 정수여야 합니다")
model = TextEmbedding(model_name=MODEL, cache_dir=os.environ.get("EMBEDDING_CACHE", "/models"), threads=2,
                      local_files_only=os.environ.get("EMBEDDING_OFFLINE") == "true")
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # 요청 본문·검색어·인증 헤더를 기록하지 않는다.

    def send_json(self, status, value):
        payload = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.send_json(200 if self.path == "/health" else 404, {"ready": self.path == "/health"})

    def do_POST(self):
        self.connection.settimeout(30)
        if self.path != "/v1/embeddings":
            return self.send_json(404, {"error": "not found"})
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + KEY):
            return self.send_json(401, {"error": "authentication required"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 131072:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            texts = body["input"]
            if isinstance(texts, str):
                texts = [texts]
            if body.get("model") != MODEL or not isinstance(texts, list) or not 1 <= len(texts) <= 16:
                raise ValueError()
            if any(not isinstance(t, str) or not t.strip() or len(t) > 2200 for t in texts):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            return self.send_json(400, {"error": "invalid embedding request"})
        if not lock.acquire(timeout=5):
            return self.send_json(429, {"error": "embedding busy; retry later"})
        try:
            vectors = list(model.embed(texts, batch_size=BATCH_SIZE))
            self.send_json(200, {"object": "list", "model": MODEL, "data": [
                {"index": i, "object": "embedding", "embedding": v.tolist()} for i, v in enumerate(vectors)
            ]})
        except Exception:
            self.send_json(503, {"error": "local embedding failed"})
        finally:
            lock.release()


server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
server.daemon_threads = True
server.serve_forever()
