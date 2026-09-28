#!/usr/bin/env bash
set -euo pipefail
: "${INCIDENT_SERVER_URL:?INCIDENT_SERVER_URL is required}"
: "${INCIDENT_API_TOKEN:?INCIDENT_API_TOKEN is required}"
export INCIDENT_NODE_HOST=${INCIDENT_NODE_HOST:-$(hostname)}
journalctl --since '-3 minutes' -n 500 -o json --no-pager |
  /usr/bin/incident push --server "$INCIDENT_SERVER_URL" --host "$INCIDENT_NODE_HOST" --source journal-push
