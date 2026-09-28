#!/usr/bin/env python3
"""ISO 통합 전 10노드 수집부터 지식 재사용까지 로컬 API를 시험한다."""

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "packaging/ki2/stage/usr/bin/kiki-incident-server"
CLI = ROOT / "packaging/ki2/stage/usr/bin/incident"
TOKEN = "local-smoke-token"


def request(base, path, method="GET", value=None):
    body = None if value is None else (value if isinstance(value, bytes) else json.dumps(value).encode())
    req = urllib.request.Request(base + path, data=body, method=method)
    if path.startswith("/api/"):
        req.add_header("X-Incident-Token", TOKEN)
    if body is not None:
        req.add_header("Content-Type", "application/x-ndjson" if isinstance(value, bytes) else "application/json")
    with urllib.request.urlopen(req, timeout=5) as res:
        data = res.read()
        return json.loads(data) if path != "/" else data


def start_server(base, port, data_file):
    env = dict(os.environ, INCIDENT_ADDR=f"127.0.0.1:{port}", INCIDENT_DATA=str(data_file), INCIDENT_API_TOKEN=TOKEN, INCIDENT_REGISTER_LOCAL_NODE="false")
    env.pop("INCIDENT_LLM_URL", None)
    process = subprocess.Popen([str(BINARY)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError(process.stderr.read().decode(errors="replace"))
        try:
            if request(base, "/health")["status"] == "ok":
                return process
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("서버가 시작되지 않았습니다")


def stop_server(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    process.stderr.close()


def main():
    if not BINARY.is_file():
        raise SystemExit("먼저 bash packaging/ki2/stage.sh 를 실행하세요")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="kiki-incident-smoke-") as tmp:
        data_file = Path(tmp) / "incidents.json"
        process = start_server(base, port, data_file)
        try:
            if b"Incident AI" not in request(base, "/"):
                raise AssertionError("Web UI 누락")
            try:
                urllib.request.urlopen(urllib.request.Request(base + "/api/collect", data=b"x", method="POST"), timeout=5)
                raise AssertionError("토큰 없이 수집이 허용됨")
            except urllib.error.HTTPError as exc:
                if exc.code != 401:
                    raise
            registered = request(base, "/api/nodes", "POST", {"host": "kiki-node-01", "address": "192.0.2.10"})
            if registered["host"] != "kiki-node-01" or request(base, "/api/nodes")[0]["status"] != "미수집":
                raise AssertionError("수동 노드 등록 실패")
            if request(base, "/api/monitoring/nodes")["configured"]:
                raise AssertionError("미설정 Prometheus가 활성화된 것으로 표시됨")
            try:
                urllib.request.urlopen(base + "/api/incidents", timeout=5)
                raise AssertionError("토큰 없이 Incident 조회가 허용됨")
            except urllib.error.HTTPError as exc:
                if exc.code != 401:
                    raise
            fault_units = {3: "kiki-demo-fault-kubelet.service", 5: "kiki-demo-fault-kubelet.service", 6: "kiki-demo-fault-containerd.service", 8: "kiki-demo-fault-network.service", 10: "kiki-demo-fault-agent.service"}
            for node in range(1, 11):
                host = f"kiki-node-{node:02d}"
                rows = [{"_HOSTNAME": host, "_SYSTEMD_UNIT": "kiki-agent.service", "MESSAGE": "node ready", "PRIORITY": "6", "__CURSOR": f"smoke-ready-{node}"}]
                if node in fault_units:
                    rows.append({"_HOSTNAME": host, "_SYSTEMD_UNIT": fault_units[node], "MESSAGE": "controlled training service failed", "PRIORITY": "3", "__CURSOR": f"smoke-fault-{node}"})
                payload = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
                result = request(base, f"/api/collect?host={host}&source=journal-push", "POST", payload)
                if result["events"] != len(rows):
                    raise AssertionError((host, result))
                if request(base, f"/api/collect?host={host}&source=journal-push", "POST", payload)["events"] != 0:
                    raise AssertionError("journal cursor 중복 제거 실패")
            push_line = (json.dumps({"_HOSTNAME": "kiki-node-01", "_SYSTEMD_UNIT": "kiki-agent.service", "MESSAGE": "push CLI ready", "PRIORITY": "6", "__CURSOR": "smoke-cli-push"}) + "\n").encode()
            subprocess.run([str(CLI), "push", "--server", base, "--host", "kiki-node-01"], input=push_line, env=dict(os.environ, INCIDENT_API_TOKEN=TOKEN), check=True, capture_output=True, timeout=10)
            incidents = request(base, "/api/incidents")
            nodes = request(base, "/api/nodes")
            if len(nodes) != 10 or sum(node["status"] == "장애" for node in nodes) != 5:
                raise AssertionError("10노드 상태 표시 실패")
            agent_status = request(base, "/api/agent/run", "POST", {})
            if agent_status["last_count"] != 10 or len(request(base, "/api/inspections")) < 10:
                raise AssertionError("상시 감시기 10노드 점검 실패")
            inspection = request(base, "/api/nodes/kiki-node-01/inspect", "POST", {})
            if inspection["ai_used"] or not inspection["analysis"]:
                raise AssertionError("모델 미설정 상태의 노드 점검 실패")
            if len(incidents) != 5 or {item["host"] for item in incidents} != {f"kiki-node-{i:02d}" for i in fault_units}:
                raise AssertionError("10노드 Incident 상관관계 실패")
            by_host = {item["host"]: item for item in incidents}
            first = by_host["kiki-node-03"]["id"]
            request(base, f"/api/incidents/{first}/diagnose", "POST", {})
            request(base, f"/api/incidents/{first}/approve", "POST", {"engineer": "smoke"})
            request(base, f"/api/incidents/{first}/feedback", "POST", {"engineer": "smoke", "resolution": "훈련 서비스 상태 검증 후 정리", "verified": True})
            related = request(base, f"/api/incidents/{by_host['kiki-node-05']['id']}/retrieve")
            if not any(item["id"] == first for item in related):
                raise AssertionError("검증된 Incident 지식 검색 실패")
        finally:
            stop_server(process)
        process = start_server(base, port, data_file)
        try:
            if len(request(base, "/api/incidents")) != 5:
                raise AssertionError("서버 재시작 후 데이터 유실")
            if not request(base, "/api/nodes")[0]["registered"]:
                raise AssertionError("수동 등록 노드 재시작 후 유실")
            if not request(base, "/api/inspections"):
                raise AssertionError("상시 점검 기록 재시작 후 유실")
        finally:
            stop_server(process)
    print("통과: Web/API, 토큰, 10노드, 상시 점검, 중복 제거, 5개 Incident, 진단, 승인, 피드백, 지식 검색, 재시작 보존")


if __name__ == "__main__":
    main()
