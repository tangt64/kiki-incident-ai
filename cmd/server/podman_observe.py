"""Fixed read-only Podman collector; stdout is a deliberately small projection."""
import base64
import datetime
import json
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


def identity(owner, mode):
    uid = os.geteuid()
    account = pwd.getpwuid(uid)
    if account.pw_name != owner or (mode == 'rootless') != (uid != 0):
        raise ValueError('identity_mismatch')
    env = dict(os.environ)
    # Inspect the registered local account's runtime, never a remote Podman connection.
    env['HOME'] = account.pw_dir
    for key in ('CONTAINER_HOST', 'CONTAINER_CONNECTION', 'DOCKER_HOST'):
        env.pop(key, None)
    if mode == 'rootless':
        runtime = '/run/user/' + str(uid)
        info = os.stat(runtime, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or not os.access(runtime, os.R_OK | os.X_OK):
            raise ValueError('runtime_directory_unavailable')
        env['XDG_RUNTIME_DIR'] = runtime
    else:
        env.pop('XDG_RUNTIME_DIR', None)
    return uid, env


def podman(args, env):
    result = subprocess.run(['podman', '--remote=false'] + args, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8, check=False)
    if len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError('runtime_output_too_large')
    # Never expose stderr: container configuration and command errors can contain secrets.
    return result.returncode, result.stdout


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(check):
    result = {'kind': check['kind'], 'from': 'node', 'state': 'unknown', 'at': timestamp()}
    timeout = check['timeout_seconds']
    if not isinstance(timeout, int) or not 1 <= timeout <= 30:
        return result
    try:
        if check['kind'] == 'http':
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            try:
                with opener.open(urllib.request.Request(check['address'], method='GET'), timeout=timeout) as response:
                    code = response.status
            except urllib.error.HTTPError as error:
                code = error.code
                error.close()
            result.update(state='passed' if 200 <= code <= 299 else 'failed', http_status=code,
                          detail='HTTP response headers received')
        elif check['kind'] == 'tcp':
            # The Go profile validator has already checked host:numeric-port syntax.
            address = check['address']
            host, port = address.rsplit(':', 1)
            with socket.create_connection((host.strip('[]'), int(port)), timeout=timeout):
                pass
            result.update(state='passed', detail='TCP connection established')
    except Exception:
        result.update(state='failed', detail='Functional connection or TLS verification failed')
    return result


def collect(request):
    owner, mode, name = request['owner'], request['mode'], request['name']
    if mode not in ('rootless', 'rootful') or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,63}', owner) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}', name):
        return {'error': 'invalid_target'}
    uid, env = identity(owner, mode)
    status, raw = podman(['info', '--format=json'], env)
    if status != 0:
        return {'error': 'runtime_info_unavailable'}
    info = json.loads(raw)
    host = info.get('host', {})
    rootless = host.get('security', {}).get('rootless')
    if not isinstance(rootless, bool) or rootless != (mode == 'rootless') or host.get('serviceIsRemote', False):
        return {'error': 'runtime_mode_mismatch'}
    out = {'owner': owner, 'uid': uid, 'rootless': rootless, 'runtime_verified': True}
    status, _ = podman(['container', 'exists', '--', name], env)
    if status == 1:
        out['missing'] = True
        return out
    if status != 0:
        return {'error': 'container_lookup_failed'}
    status, raw = podman(['container', 'inspect', '--', name], env)
    if status != 0:
        return {'error': 'container_inspect_failed'}
    values = json.loads(raw)
    if not isinstance(values, list) or len(values) != 1:
        return {'error': 'invalid_container_result'}
    item = values[0]
    state = item.get('State', {})
    health = state.get('Healthcheck') or state.get('Health') or {}
    config = item.get('Config', {}).get('Healthcheck') or item.get('Config', {}).get('HealthCheck') or {}
    test = config.get('Test') or []
    logs = health.get('Log') or []
    out.update(container_id=item.get('Id') or item.get('ID'), name=item.get('Name', ''),
               status=state.get('Status', ''), exit_code=state.get('ExitCode', 0),
               health_configured=bool(test) and test != ['NONE'], health_status=health.get('Status', ''))
    for key, value in [('started_at', state.get('StartedAt')), ('health_checked_at', logs[-1].get('End') if logs else None)]:
        if value:
            out[key] = value
    checks = []
    if state.get('Status') == 'running' and request.get('expected_state') == 'running':
        # Go's runtime recheck intentionally sends a nil slice as JSON null.
        for index, check in enumerate(request.get('checks') or []):
            if check.get('from') == 'node' and check.get('kind') in ('http', 'tcp'):
                checks.append({'index': index, 'result': probe(check)})
    out['node_checks'] = checks
    return out


def main():
    # A disconnected SSH client must not leave an unbounded diagnostic process.
    signal.alarm(18)
    try:
        request = json.loads(base64.b64decode(sys.argv[1], validate=True))
        output = collect(request)
    except Exception:
        output = {'error': 'collection_failed'}
    print(json.dumps(output, separators=(',', ':')))


if __name__ == '__main__':
    main()
