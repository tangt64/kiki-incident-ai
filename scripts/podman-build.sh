set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec podman build --ignorefile "$root/.containerignore" -t "${KIKI_IMAGE:-localhost/kiki-incident-ai:v1.0.0-beta.6}" -f "$root/Containerfile" "$root"
