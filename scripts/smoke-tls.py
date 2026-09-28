#!/usr/bin/env python3
"""내부망 배포 전에 임시 인증서로 HTTPS 바인드와 API 인증을 시험한다."""

import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "packaging/ki2/stage/usr/bin/kiki-incident-server"


def main():
    with tempfile.TemporaryDirectory(prefix="kiki-incident-tls-") as directory:
        temp = Path(directory)
        cert, key = temp / "cert.pem", temp / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, INCIDENT_ADDR=f"0.0.0.0:{port}", INCIDENT_API_TOKEN="tls-smoke-token",
                   INCIDENT_TLS_CERT_FILE=str(cert), INCIDENT_TLS_KEY_FILE=str(key),
                   INCIDENT_DATA=str(temp / "incidents.json"))
        server = subprocess.Popen([str(BINARY)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            context = ssl.create_default_context(cafile=str(cert))
            base = f"https://localhost:{port}"
            for _ in range(60):
                if server.poll() is not None:
                    raise RuntimeError(server.stderr.read().decode(errors="replace"))
                try:
                    with urllib.request.urlopen(base + "/health", context=context, timeout=2) as res:
                        if json.load(res)["status"] == "ok":
                            break
                except (urllib.error.URLError, ConnectionError):
                    time.sleep(0.1)
            else:
                raise RuntimeError("HTTPS 서버가 시작되지 않았습니다")
            try:
                urllib.request.urlopen(base + "/api/nodes", context=context, timeout=2)
                raise AssertionError("인증되지 않은 API 조회가 허용됐습니다")
            except urllib.error.HTTPError as exc:
                if exc.code != 401:
                    raise
            req = urllib.request.Request(base + "/api/nodes", headers={"X-Incident-Token": "tls-smoke-token"})
            with urllib.request.urlopen(req, context=context, timeout=2) as res:
                if json.load(res) != []:
                    raise AssertionError("인증된 API 조회 실패")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
            server.stderr.close()
    print("통과: 외부 바인드 HTTPS, 신뢰 인증서 검증, API 토큰")


if __name__ == "__main__":
    main()
