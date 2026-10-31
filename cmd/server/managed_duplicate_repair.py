"""Bounded recovery for this tool's duplicate monitoring stack only."""
import json, pathlib, subprocess, sys, time, urllib.request

SERVICES = {'prometheus': 'kiki-prometheus', 'node-exporter': 'kiki-node-exporter', 'loki': 'kiki-loki', 'alloy': 'kiki-alloy'}

def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError(result.stderr[-1000:] or 'command failed')
    return result.stdout

def inspect(name):
    return json.loads(run('podman', 'inspect', name))[0]

def ready(port, path):
    with urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=3) as response:
        if response.status != 200:
            raise RuntimeError('managed replacement not ready')

def discover():
    names = run('podman', 'ps', '-a', '--format', '{{.Names}}').splitlines()
    if len(names) > 64:
        raise RuntimeError('container count exceeds bounded inspection')
    duplicates = []
    for name in names:
        c = inspect(name)
        labels = c.get('Config', {}).get('Labels') or {}
        service = labels.get('com.docker.compose.service')
        if labels.get('com.docker.compose.project') != 'kiki-observability' or service not in SERVICES:
            continue
        if not c['State']['Running'] or int(c.get('RestartCount', 0)) < 10:
            continue
        replacement = inspect(SERVICES[service])
        if (replacement.get('Config', {}).get('Labels') or {}).get('kiki.managed') != 'node-bootstrap' or not replacement['State']['Running']:
            raise RuntimeError('healthy managed replacement missing: ' + service)
        duplicates.append({'name': name, 'service': service, 'restarts': c['RestartCount'], 'restart_policy': c['HostConfig']['RestartPolicy']['Name']})
    if duplicates:
        # Historical restart counts alone do not prove a current restart loop.
        time.sleep(2)
        duplicates = [item for item in duplicates if int(inspect(item['name']).get('RestartCount', 0)) > item['restarts']]
    if duplicates:
        ready(9090, '/-/ready')
        ready(3100, '/ready')
    return duplicates

mode = sys.argv[1]
if mode not in ['check', 'execute']:
    raise RuntimeError('unsupported mode')
duplicates = discover()
if mode == 'execute':
    if not duplicates:
        raise RuntimeError('current duplicate restart-loop evidence missing')
    backup = pathlib.Path('/opt/kiki-observability/recovery-records')
    backup.mkdir(parents=True, exist_ok=True, mode=0o700)
    record = backup / ('duplicates-%d.json' % time.time_ns())
    record.write_text(json.dumps(duplicates))
    record.chmod(0o600)
    for item in duplicates:
        name = item['name']
        run('podman', 'stop', '--time', '5', name)
        run('podman', 'update', '--restart=no', name)
    time.sleep(2)
    for item in duplicates:
        c = inspect(item['name'])
        if c['State']['Running'] or c['HostConfig']['RestartPolicy']['Name'] not in ['', 'no']:
            raise RuntimeError('duplicate retirement verification failed')
        replacement = inspect(SERVICES[item['service']])
        if not replacement['State']['Running']:
            raise RuntimeError('replacement lost during repair')
    ready(9090, '/-/ready')
    ready(3100, '/ready')
print(json.dumps({'duplicates': duplicates, 'mode': mode, 'retired': mode == 'execute'}))
