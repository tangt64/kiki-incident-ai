"""모델 PC의 GPU 0을 읽어 로컬 전용 상태 조회에 응답합니다."""
import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer


class GPUHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/gpu" or self.headers.get("Host") != "127.0.0.1:18186":
            return self.send_error(404)
        try:
            data = subprocess.check_output([
                "nvidia-smi", "-i", "0",
                "--query-gpu=utilization.gpu,memory.used,memory.total,power.draw",
                "--format=csv,noheader,nounits",
            ], text=True, timeout=2, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            percent, used, total, watts = data.strip().split(",")
            payload = json.dumps(dict(percent=int(percent), used_mib=int(used),
                                      total_mib=int(total), watts=float(watts)), allow_nan=False).encode()
        except (ValueError, OSError, subprocess.SubprocessError):
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18186), GPUHandler).serve_forever()
