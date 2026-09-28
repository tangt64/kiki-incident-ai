#!/usr/bin/env python3
"""Windows 루프백 LLM을 WSL 전용 가상 어댑터에만 전달한다."""

import argparse
import select
import socket
import socketserver


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection(("127.0.0.1", self.server.target_port), timeout=10)
        except OSError:
            return
        with upstream:
            self.request.settimeout(120)
            upstream.settimeout(120)
            peers = (self.request, upstream)
            while True:
                try:
                    ready, _, _ = select.select(peers, [], [], 120)
                    if not ready:
                        return
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is self.request else self.request).sendall(data)
                except (OSError, TimeoutError):
                    return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="WSL 전용 Windows LLM TCP 전달기")
    parser.add_argument("--bind", required=True, help="Windows WSL 가상 어댑터 주소")
    parser.add_argument("--listen-port", type=int, default=18080)
    parser.add_argument("--target-port", type=int, default=8080)
    args = parser.parse_args()
    with Server((args.bind, args.listen_port), Handler) as server:
        server.target_port = args.target_port
        print(f"WSL relay: {args.bind}:{args.listen_port} -> 127.0.0.1:{args.target_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
