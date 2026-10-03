#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"
go test ./...
go vet ./...
stage="$repo_root/packaging/ki2/stage"
mkdir -p "$stage/usr/bin" "$stage/usr/share/kiki-incident-ai/web" "$stage/usr/share/kiki-incident-ai/demo" "$stage/usr/share/kiki-incident-ai/runbooks" "$stage/usr/lib/systemd/system" "$stage/usr/libexec/kiki-incident-ai"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$stage/usr/bin/kiki-incident-server" ./cmd/server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$stage/usr/bin/incident" ./cmd/incident
chmod 0755 "$stage/usr/bin/kiki-incident-server" "$stage/usr/bin/incident"
cp -R web/. "$stage/usr/share/kiki-incident-ai/web/"
install -m644 runbooks/kiki-demo-fault-clear.yml "$stage/usr/share/kiki-incident-ai/runbooks/kiki-demo-fault-clear.yml"
install -m755 scripts/kiki-demo-fault.sh "$stage/usr/share/kiki-incident-ai/demo/kiki-demo-fault.sh"
install -m644 packaging/ki2/kiki-incident-ai.service "$stage/usr/lib/systemd/system/kiki-incident-ai.service"
install -m644 packaging/ki2/kiki-incident-push.service "$stage/usr/lib/systemd/system/kiki-incident-push.service"
install -m644 packaging/ki2/kiki-incident-push.timer "$stage/usr/lib/systemd/system/kiki-incident-push.timer"
install -m755 packaging/ki2/push-journal.sh "$stage/usr/libexec/kiki-incident-ai/push-journal.sh"
echo "KI2 source staged: $stage"
