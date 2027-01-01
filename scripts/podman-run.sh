set -eu
env_file=${1:?Usage: bash scripts/podman-run.sh /path/to/incident.env}
test -r "$env_file"
exec podman run --pull=never -d --name "${KIKI_CONTAINER:-kiki-incident-ai}" --network host \
  --env-file "$env_file" -e INCIDENT_ADDR="${KIKI_ADDR:-127.0.0.1:8088}" \
  -v "${KIKI_VOLUME:-kiki-incident-data}:/data:Z,U" \
  "${KIKI_IMAGE:-localhost/kiki-incident-ai:v1.0.0-beta.6}"
