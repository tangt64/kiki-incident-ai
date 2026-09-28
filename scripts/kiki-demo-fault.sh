#!/usr/bin/env bash
# 격리된 터미널 랩의 시연 전용 transient systemd 서비스만 조작한다.
set -euo pipefail

usage() {
  echo '사용법: sudo bash kiki-demo-fault.sh start|clear SCENARIO' >&2
  echo 'SCENARIO: kubelet | containerd | network | firewall | agent' >&2
  exit 2
}

[[ $# -eq 2 ]] || usage
action=$1
scenario=$2
case "$scenario" in
  kubelet|containerd|network|firewall|agent) ;;
  *) usage ;;
esac
[[ $EUID -eq 0 ]] || { echo 'root 권한이 필요합니다' >&2; exit 1; }
unit="kiki-demo-fault-${scenario}.service"
case "$action" in
  start)
    if systemctl list-units --all --plain --no-legend "$unit" | grep -Fq "$unit"; then
      echo "이미 존재하는 실습 서비스입니다: $unit" >&2
      exit 1
    fi
    systemd-run --unit="${unit%.service}" --description="KIKI-OS incident training: $scenario" \
      /bin/sh -c 'echo "KIKI-OS training incident: controlled demo service failed" >&2; exit 1'
    echo "실습 장애 발생: $unit"
    ;;
  clear)
    systemctl reset-failed "$unit"
    echo "실습 서비스 실패 상태 정리: $unit"
    ;;
  *) usage ;;
esac
