#!/usr/bin/env python3
"""터미널 랩 노드 CSV에서 Incident gatewayd 대상 설정을 생성한다."""

import argparse
import csv
import ipaddress
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, help="id,host,address,role 열이 있는 CSV")
    parser.add_argument("output", type=Path, help="생성할 gatewayd 대상 JSON")
    parser.add_argument("--scheme", choices=("http", "https"), default="https")
    parser.add_argument("--port", type=int, default=19531)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port는 1~65535여야 합니다")
    with args.inventory.open(newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 10:
        parser.error("KIKI-OS 노드가 정확히 10대여야 합니다")
    targets = []
    seen = set()
    for row in rows:
        node_id = row["id"].strip()
        host = row["host"].strip()
        address = row["address"].strip()
        if not node_id or node_id in seen or not host:
            parser.error("노드 ID 중복 또는 호스트명 누락")
        seen.add(node_id)
        try:
            ipaddress.ip_address(address)
        except ValueError:
            parser.error(f"{node_id}: 실제 IP 주소를 입력하세요: {address}")
        targets.append({
            "id": node_id,
            "name": f"{host} ({row['role'].strip()})",
            "url": f"{args.scheme}://{address}:{args.port}",
            "host": host,
            **({"allow_http": True} if args.scheme == "http" else {}),
        })
    args.output.write_text(json.dumps(targets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
