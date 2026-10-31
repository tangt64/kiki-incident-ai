"""Loaded with podman_observe.py definitions in an isolated module namespace."""
import time


def normalized_runtime_time(value):
    if not value:
        return None
    match = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})', value)
    if not match:
        raise ValueError('invalid_runtime_timestamp')
    instant = datetime.datetime.fromisoformat(match[1] + match[3].replace('Z', '+00:00'))
    fraction = (match[2] or '').ljust(9, '0')
    if instant == datetime.datetime.min.replace(tzinfo=datetime.timezone.utc) and fraction == '000000000':
        return None
    return instant, fraction


def same_time(left, right):
    try:
        return normalized_runtime_time(left) == normalized_runtime_time(right)
    except (ValueError, TypeError):
        return False


def recover(request):
    action = request.get('action')
    cid = request.get('container_id', '')
    deadline = request.get('not_after', 0)
    if action not in ('start', 'restart') or not re.fullmatch(r'[a-f0-9]{64}', cid):
        return {'error': 'invalid_recovery_target'}
    if not isinstance(deadline, (int, float)) or not 0 < deadline - time.time() <= 30:
        return {'error': 'execution_window_expired'}
    before = collect(dict(owner=request['owner'], mode=request['mode'], name=request['name'], expected_state='running', checks=[]))
    if before.get('error') or not before.get('runtime_verified') or before.get('missing') or before.get('container_id') != cid or before.get('uid') != request.get('uid') or before.get('owner') != request['owner'] or before.get('rootless') != (request['mode'] == 'rootless'):
        return {'error': 'execution_identity_changed'}
    if before.get('name') != request['name'] and cid != request['name']:
        return {'error': 'container_identity_changed'}
    status = before.get('status')
    if status != request.get('expected_runtime_state') or not same_time(before.get('started_at'), request.get('expected_started_at')) or before.get('health_status', '') != request.get('expected_health_status', ''):
        return {'error': 'runtime_changed_since_preflight'}
    if (action == 'start' and status not in ('exited', 'stopped', 'created')) or (action == 'restart' and status != 'running'):
        return {'error': 'action_no_longer_needed'}
    uid, env = identity(request['owner'], request['mode'])
    if uid != request['uid'] or time.time() >= deadline:
        return {'error': 'execution_window_or_identity_changed'}
    # One exact instance, one fixed command. Never operate by a name after the
    # final check, and never accept arbitrary flags, --all, scripts or commands.
    args = ['container', 'start', '--', cid] if action == 'start' else ['container', 'restart', '--time', '5', '--', cid]
    status, _ = podman(args, env)
    if status != 0:
        return {'error': 'podman_action_failed_or_unknown'}
    return {'command_succeeded': True, 'container_id': cid, 'uid': uid, 'owner': request['owner'], 'action': action}


def recovery_main():
    signal.alarm(18)
    try:
        request = json.loads(base64.b64decode(sys.argv[1], validate=True))
        result = recover(request)
    except Exception:
        result = {'error': 'recovery_failed_or_unknown'}
    print(json.dumps(result, separators=(',', ':')))
