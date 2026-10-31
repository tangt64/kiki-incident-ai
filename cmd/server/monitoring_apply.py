# Fixed installation helper shipped with the reviewed monitoring bundle.
import json, pathlib, shutil, subprocess, time, urllib.request

stage = pathlib.Path('/opt/kiki-observability')
manifest = json.loads((stage / 'monitoring.json').read_text())
stack = manifest.get('stack', 'both')
changes = []

def command(*args):
    result = subprocess.run(list(args), capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr[-3000:] or result.stdout[-3000:] or 'command failed')
    return result.stdout

def inspect(name):
    result = subprocess.run(['podman', 'inspect', name], capture_output=True, text=True, timeout=15)
    if result.returncode:
        return None
    return json.loads(result.stdout)[0]

def ready(port, path):
    try:
        with urllib.request.urlopen('http://127.0.0.1:%s%s' % (port, path), timeout=3) as response:
            return response.status == 200
    except Exception:
        return False

def labels(container):
    return container.get('Config', {}).get('Labels') or {}

prom = inspect('kiki-prometheus')
loki = inspect('kiki-loki')
use_bootstrap = (stack == 'loki' or prom and labels(prom).get('kiki.managed') == 'node-bootstrap') and (stack == 'prometheus' or loki and labels(loki).get('kiki.managed') == 'node-bootstrap')

if use_bootstrap:
    # Preserve the existing volumes and localhost ports; never take over an unmanaged service.
    backups = {}
    try:
        if stack != 'loki':
            target = pathlib.Path('/opt/kiki-node-bootstrap')
            for name in ['prometheus.yml', 'alerts.yml']:
                destination = target / name
                if not destination.is_file():
                    raise RuntimeError('managed configuration path missing: ' + str(destination))
                backups[name] = destination.read_bytes()
                destination.with_suffix(destination.suffix + '.before-auto-repair').write_bytes(backups[name])
                shutil.copyfile(stage / name, destination)
            command('podman', 'exec', 'kiki-prometheus', 'promtool', 'check', 'config', '/etc/prometheus/prometheus.yml')
        # Stop only duplicate containers owned by this tool's compose project.
        for name in command('podman', 'ps', '-a', '--format', '{{.Names}}').splitlines():
            container = inspect(name)
            service = labels(container or {}).get('com.docker.compose.service')
            desired = ['prometheus', 'node-exporter'] if stack == 'prometheus' else ['loki', 'alloy'] if stack == 'loki' else ['prometheus', 'node-exporter', 'loki', 'alloy']
            if container and labels(container).get('com.docker.compose.project') == 'kiki-observability' and service in desired:
                # Stopping alone leaves an old restart policy armed for the next reboot.
                # Preserve the container and its data, but retire the duplicate permanently.
                # Stop first: updating a container that exits every second can race crun.
                command('podman', 'stop', name)
                command('podman', 'update', '--restart=no', name)
                changes.append('도구가 생성한 중복 컨테이너 자동 재시작 해제·정지: ' + name)
        if stack != 'loki':
            command('podman', 'restart', 'kiki-prometheus')
            changes.append('기존 관리형 Prometheus 재사용 · 검증된 수집/알림 규칙 적용')
        if stack != 'prometheus':
            command('podman', 'start', 'kiki-loki')
            alloy = inspect('kiki-alloy')
            if alloy and labels(alloy).get('kiki.managed') == 'node-bootstrap':
                command('podman', 'start', 'kiki-alloy')
            changes.append('기존 관리형 Loki/Alloy 재사용')
    except Exception:
        for name, content in backups.items():
            (pathlib.Path('/opt/kiki-node-bootstrap') / name).write_bytes(content)
        if backups:
            subprocess.run(['podman', 'restart', 'kiki-prometheus'], capture_output=True, timeout=30)
        raise
else:
    for port, path, service in [(9090, '/-/ready', 'prometheus'), (3100, '/ready', 'loki')]:
        if (stack == 'loki' and service == 'prometheus') or (stack == 'prometheus' and service == 'loki'):
            continue
        if ready(port, path):
            own = any(labels(inspect(name) or {}).get('com.docker.compose.project') == 'kiki-observability' and labels(inspect(name) or {}).get('com.docker.compose.service') == service for name in command('podman', 'ps', '--format', '{{.Names}}').splitlines())
            if not own:
                raise RuntimeError('unmanaged port conflict: ' + str(port) + ' · 기존 서비스의 소유권 확인 필요')
    command('podman', 'compose', '-f', str(stage / 'compose.yml'), 'up', '-d')
    if stack != 'loki':
        # Compose does not recreate a container merely because a bind-mounted config changed.
        for name in command('podman', 'ps', '--format', '{{.Names}}').splitlines():
            container = inspect(name)
            if labels(container or {}).get('com.docker.compose.project') == 'kiki-observability' and labels(container or {}).get('com.docker.compose.service') == 'prometheus':
                command('podman', 'exec', name, 'promtool', 'check', 'config', '/etc/prometheus/prometheus.yml')
                command('podman', 'restart', name)
    changes.append('검토한 컨테이너 구성 적용')

checks = [(9090, '/-/ready')] if stack == 'prometheus' else [(3100, '/ready')] if stack == 'loki' else [(9090, '/-/ready'), (3100, '/ready')]
deadline = time.monotonic() + 45
while not all(ready(port, path) for port, path in checks):
    if time.monotonic() >= deadline:
        raise RuntimeError('container readiness timeout · 컨테이너 시작 후 API 준비 실패')
    time.sleep(3)
print('KIKI_OBSERVABILITY_RESULT=' + json.dumps({'changes': changes, 'ready': True}, ensure_ascii=False))
