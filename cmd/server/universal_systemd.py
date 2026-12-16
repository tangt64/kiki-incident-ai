"""Fixed systemd discovery/inspection/recovery tools; no model-supplied commands."""
import base64, hashlib, json, re, subprocess, sys

request = json.loads(base64.b64decode(sys.argv[1]))
operation, unit = request['operation'], request.get('unit', '')

def command(args, timeout=12):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError('systemd tool failed')
    return p.stdout

def status():
    raw = command(['systemctl', 'show', '--no-pager', '--property=Id,ActiveState,SubState,Result,LoadState,FragmentPath,ExecMainCode,ExecMainStatus,NRestarts,ConditionResult,AssertResult', '--', unit])
    fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    if fields.get('Id') != unit or fields.get('LoadState') != 'loaded':
        raise RuntimeError('unit identity unavailable')
    with open('/etc/machine-id', encoding='ascii') as f:
        machine = f.read().strip()
    identity = hashlib.sha256((machine + '\n' + unit + '\n' + fields['FragmentPath']).encode()).hexdigest()
    state = 'healthy' if fields['ActiveState'] == 'active' else 'failed' if fields['ActiveState'] == 'failed' else 'unknown'
    return dict(identity=identity, state=state, facts=fields)

if operation == 'discover':
    raw = command(['systemctl', 'list-units', '--failed', '--type=service', '--all', '--plain', '--no-legend', '--no-pager'])
    units = [line.split()[0] for line in raw.splitlines() if line.strip()]
    if len(units) > 512:
        raise RuntimeError('resource discovery limit exceeded')
    print(json.dumps(units))
else:
    if not re.fullmatch(r'[A-Za-z0-9_.@:-]{1,240}\.service', unit):
        raise RuntimeError('invalid exact unit')
    evidence = status()
    if operation == 'restart':
        # The SSH transport supplies elevation. Recheck identity/state immediately
        # before the fixed operation. No shell execution or arbitrary arguments.
        if evidence['identity'] != request.get('identity') or evidence['state'] != 'failed':
            raise RuntimeError('target changed or no longer failed')
        expected = {k: v for k, v in request.get('facts', {}).items() if k != 'DiagnosticSignals'}
        if evidence['facts'] != expected:
            raise RuntimeError('reviewed facts changed')
        command(['systemctl', 'restart', '--', unit], timeout=30)
        print(json.dumps({'executed': True}))
    elif operation in ('status', 'diagnostics', 'verification'):
        if operation == 'diagnostics':
            # Convert bounded journal data to fixed signals locally. Raw log
            # content, environment and command lines never reach the model/store.
            p = subprocess.run(['journalctl', '--system', '--unit', unit, '--lines=30', '--output=json', '--no-pager'], capture_output=True, text=True, timeout=10)
            # An unavailable/partial query is not evidence that no blocker exists.
            # Only a successful, bounded, fully parseable response is complete.
            evidence['diagnostics_status'] = 'complete'
            if p.returncode:
                evidence['diagnostics_status'] = 'failed'
            elif p.stderr.strip():
                # journalctl can return zero while warning about inaccessible
                # journals/partial visibility. Never equate that with full access.
                evidence['diagnostics_status'] = 'incomplete'
            elif len(p.stdout.encode('utf-8')) > 65536:
                evidence['diagnostics_status'] = 'truncated'
            signals = set()
            for line in p.stdout.splitlines() if evidence['diagnostics_status'] == 'complete' else []:
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict) or not isinstance(event.get('MESSAGE', ''), str):
                        raise ValueError('unsupported journal record')
                    message = event.get('MESSAGE', '').lower()
                except (ValueError, TypeError):
                    evidence['diagnostics_status'] = 'invalid'
                    break
                for pattern, signal in [('permission denied', 'permission_denied'), ('no space left', 'storage_exhausted'), ('out of memory', 'memory_exhausted'), ('address already in use', 'port_conflict'), ('duplicate log entry', 'configuration_error'), ('syntax error', 'configuration_error'), ('configuration error', 'configuration_error'), ('failed', 'failure_recorded')]:
                    if pattern in message:
                        signals.add(signal)
            evidence['facts']['DiagnosticSignals'] = (','.join(sorted(signals)) or 'no_classified_signal') if evidence['diagnostics_status'] == 'complete' else 'unavailable'
        print(json.dumps(evidence))
    else:
        raise RuntimeError('unsupported tool')
