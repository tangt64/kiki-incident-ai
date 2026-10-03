#!/bin/sh
# Isolated local check: no remote node commands or real server data.
set -eu
image=${1:-localhost/kiki-incident-ai:ux-review}
test_tag="kiki-container-test-$(date +%s)-$$"
test_volume="$test_tag-data"
test_token=$(openssl rand -hex 24)
cleanup() {
  podman --cgroup-manager=cgroupfs rm -f "$test_tag" >/dev/null 2>&1 || true
  podman volume rm "$test_volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
podman volume create "$test_volume" >/dev/null
start() {
  podman --cgroup-manager=cgroupfs run -d --name "$test_tag" --cgroups=disabled \
    --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 \
    -v "$test_volume:/data" \
    -e INCIDENT_API_TOKEN="$test_token" -e INCIDENT_ADDR=127.0.0.1:19088 \
    "$image" >/dev/null
  attempts=0
  until podman exec "$test_tag" curl -fsS http://127.0.0.1:19088/health >/dev/null 2>&1; do
    attempts=$((attempts+1))
    if [ "$attempts" -ge 20 ]; then podman logs "$test_tag";exit 1;fi
    sleep 1
  done
}
start
podman exec "$test_tag" sh -c 'test "$(id -u)" = 10001 && test -w /data && test -w "$HOME/.ssh" && command -v ssh && command -v sshpass && ansible-playbook --version | head -n 1 && tofu version | head -n 1 && python3 --version'
podman exec -i "$test_tag" python3 - <<'PY'
import json,os,urllib.request
root='http://127.0.0.1:19088'
header={'X-Incident-Token':os.environ['INCIDENT_API_TOKEN'],'Content-Type':'application/json'}
request=urllib.request.Request(root+'/api/nodes',json.dumps({'host':'container-volume-check','address':''}).encode(),header,method='POST')
with urllib.request.urlopen(request) as response: assert response.status==201
with urllib.request.urlopen(root+'/') as response:
    html=response.read().decode(); assert '/ux.js?' in html and 'conversation-toggle' in html
print('PASS: unprivileged runtime, operational UI, persistent node registered')
PY
podman rm -f "$test_tag" >/dev/null
start
podman exec -i "$test_tag" python3 - <<'PY'
import json,os,urllib.request
request=urllib.request.Request('http://127.0.0.1:19088/api/nodes',headers={'X-Incident-Token':os.environ['INCIDENT_API_TOKEN']})
with urllib.request.urlopen(request) as response:
    assert any(node['host']=='container-volume-check' for node in json.load(response))
print('PASS: registered node survives container recreation')
PY
