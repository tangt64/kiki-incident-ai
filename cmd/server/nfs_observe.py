"""Read-only, projected Linux NFS diagnostics. No mount/export/config changes."""
import base64
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys

MAX_BYTES = 2 * 1024 * 1024
LOCK_ROOT = '/tmp'
FLAGS = set('defaults rw ro hard soft softerr softreval nosoftreval sync async atime noatime diratime nodiratime relatime norelatime lazytime nolazytime exec noexec suid nosuid dev nodev _netdev nofail auto noauto user nouser users lock nolock ac noac sharecache nosharecache resvport noresvport root_squash no_root_squash all_squash no_all_squash secure insecure subtree_check no_subtree_check wdelay no_wdelay crossmnt hide nohide secure_locks insecure_locks tcp udp rdma intr nointr x-systemd.automount seclabel noseclabel fsc nofsc cto nocto acl noacl rdirplus nordirplus migration nomigration'.split())
NUMERIC = set('port mountport mountvers rsize wsize namlen timeo retrans retry actimeo acregmin acregmax acdirmin acdirmax nconnect anonuid anongid fsid minorversion'.split())


def read_file(path, limit=MAX_BYTES):
    try:
        with open(path, 'rb') as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            return 'unknown', ''
        return 'ok', data.decode('utf-8', errors='strict')
    except FileNotFoundError:
        return 'missing', ''
    except (OSError, UnicodeError):
        return 'unknown', ''


def unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)


def options(values):
    projected, unknown, conflict = [], False, False
    seen = {}
    groups = {'ro': 'access', 'rw': 'access', 'hard': 'retry', 'soft': 'retry', 'softerr': 'retry',
              'root_squash': 'root', 'no_root_squash': 'root', 'all_squash': 'all', 'no_all_squash': 'all',
              'sync': 'sync', 'async': 'sync', 'subtree_check': 'subtree', 'no_subtree_check': 'subtree'}
    tokens = values.split(',') if isinstance(values, str) else values
    tokens = [v for v in tokens if v]
    scoped = sum(v.startswith('sec=') for v in tokens) > 1
    for item in tokens:
        key, separator, value = item.partition('=')
        known = item in FLAGS
        if separator:
            known = (key in NUMERIC and value.isdigit() and len(value) <= 12 or
                     key in ('vers', 'nfsvers') and value in ('2', '3', '4', '4.0', '4.1', '4.2') or
                     key in ('proto', 'mountproto') and value in ('tcp', 'tcp6', 'udp', 'udp6', 'rdma', 'rdma6') or
                     key == 'sec' and all(v in ('sys', 'none', 'krb5', 'krb5i', 'krb5p') for v in value.split(':')) or
                     key == 'local_lock' and value in ('all', 'none', 'posix', 'flock') or
                     key == 'lookupcache' and value in ('all', 'none', 'pos', 'positive') or
                     key == 'xprtsec' and all(v in ('none', 'tls', 'mtls') for v in value.split(':')))
        group = groups.get(item, key if separator else item)
        if group in seen and seen[group] != item:
            if key == 'sec':
                scoped = True
            else:
                conflict = True
        seen[group] = item
        if known:
            if item not in projected:
                projected.append(item)
        else:
            # Never return arbitrary option values (credentials, labels, contexts).
            unknown = True
    return {'options': projected, 'unsupported': unknown or scoped, 'conflict': conflict and not scoped}


def source_parts(value):
    if value.startswith('['):
        match = re.fullmatch(r'\[([^]]+)\]:(/.*)', value)
        return (match[1], match[2]) if match else ('', '')
    host, separator, path = value.partition(':')
    if not separator or not path.startswith('/') or not re.fullmatch(r'[A-Za-z0-9_.-]+', host):
        return '', ''
    return host, path


def host_equal(left, right):
    try:
        return ipaddress.ip_address(left) == ipaddress.ip_address(right)
    except ValueError:
        return left.rstrip('.').lower() == right.rstrip('.').lower()


def bounded_table(state, entries, issues=None):
    issues = issues or []
    if len(entries) > 64 or len(issues) > 16:
        state = 'unknown'
    return dict(state=state, entries=entries[:64], issues=issues[:16])


def mount_table(text, target):
    matches, complete = [], True
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 10 or '-' not in fields:
            complete = False
            continue
        index = fields.index('-')
        if index < 6 or len(fields) < index + 4:
            complete = False
            continue
        if unescape(fields[4]) != target:
            continue
        host, path = source_parts(unescape(fields[index + 2]))
        entry = dict(target=target, mount_id=fields[0], fstype=fields[index + 1], server=host, export_path=path)
        # addr/clientaddr are diagnostic noise, not an unclassified policy.
        # VFS mount flags and shared superblock flags have different scopes.
        # A read-only bind/remount may legitimately have VFS ro and superblock rw.
        # Either layer can deny writes; do not treat that as a configuration conflict.
        raw = (fields[5] + ',' + fields[index + 3]).split(',')
        access = 'ro' if 'ro' in raw else 'rw'
        raw = [access] + [value for value in raw if value not in ('ro', 'rw')]
        entry.update(options(','.join(v for v in raw if not v.startswith(('addr=', 'clientaddr=', 'mountaddr=')))))
        matches.append(entry)
    return bounded_table('ok' if complete else 'unknown', matches)


def fstab_table(text, target):
    entries, issues = [], []
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith('#'):
            continue
        fields = fields[:next((i for i, value in enumerate(fields) if value.startswith('#')), len(fields))]
        related = len(fields) > 1 and unescape(fields[1]) == target
        if len(fields) < 4 or len(fields) > 6:
            issues.append(dict(code='fstab.syntax', line=number, related=related))
            continue
        if not related:
            continue
        if any(not value.isdigit() for value in fields[4:]):
            issues.append(dict(code='fstab.numeric_fields', line=number, related=True))
        host, path = source_parts(unescape(fields[0]))
        entry = dict(target=target, fstype=fields[2], server=host, export_path=path, line=number)
        entry.update(options(fields[3]))
        entries.append(entry)
    return bounded_table('ok' if not issues else 'invalid' if any(v['related'] for v in issues) else 'unknown', entries, issues)


def tokenize(line):
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.escape = ''
    lexer.commenters = '#'
    return list(lexer)


def export_table(text, target, verbose=False):
    entries, issues, pending = [], [], ''
    logical = text.replace('\\\n', ' ')
    for number, line in enumerate(logical.splitlines(), 1):
        try:
            tokens = tokenize(line)
        except ValueError:
            issues.append(dict(code='exports.syntax', line=number, related=target in line))
            continue
        if not tokens:
            continue
        if verbose and not tokens[0].startswith('/') and pending:
            tokens.insert(0, pending)
        path = unescape(tokens[0])
        if not path.startswith('/'):
            issues.append(dict(code='exports.syntax', line=number, related=False))
            continue
        pending = path
        if verbose and len(tokens) == 1:
            continue
        if path != target:
            continue
        defaults = []
        for token in tokens[1:] or ['*']:
            if token.startswith('-'):
                defaults = token[1:].split(',')
                continue
            match = re.fullmatch(r'([^()]*)\(([^()]*)\)', token)
            if match:
                client, raw = match[1] or '*', match[2].split(',')
            elif '(' not in token and ')' not in token:
                client, raw = token, []
            else:
                issues.append(dict(code='exports.syntax', line=number, related=True))
                continue
            if client == '<world>':
                client = '*'
            if not re.fullmatch(r'[A-Za-z0-9_*?@:\[][A-Za-z0-9_.:*?/@\[\]-]{0,252}', client):
                issues.append(dict(code='exports.client_syntax', line=number, related=True))
                continue
            entry = dict(target=target, client=client, line=number)
            entry.update(options(defaults + raw))
            if client.count('[') != client.count(']') or '[]' in client:
                entry['unsupported'] = True
            entries.append(entry)
    return bounded_table('ok' if not issues else 'invalid' if any(v['related'] for v in issues) else 'unknown', entries, issues)


def run_readonly(args):
    try:
        completed = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2, check=False, env={**os.environ, 'LC_ALL': 'C'})
        if len(completed.stdout) > MAX_BYTES or completed.returncode != 0:
            return 'unknown', ''
        return 'ok', completed.stdout.decode('utf-8', errors='strict')
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return 'unknown', ''


METADATA_WORKER = r'''
import base64,errno,json,os,pwd,stat,sys
request=json.loads(base64.b64decode(sys.argv[1]))
try:
    identity=pwd.getpwuid(os.geteuid()).pw_name
    value=os.stat(request['path'])
    output={'state':'ok','uid':value.st_uid,'gid':value.st_gid,'mode':format(stat.S_IMODE(value.st_mode),'04o'),'directory':stat.S_ISDIR(value.st_mode),'actor':identity,'actor_uid':os.geteuid()}
    for key,flag in [('read',os.R_OK),('write',os.W_OK),('execute',os.X_OK)]:
        if request['policy'].get(key) and (not request['policy'].get('user') or request['policy']['user']==identity):
            output[key]=os.access(request['path'],flag,effective_ids=True)
    try:
        os.getxattr(request['path'],'system.posix_acl_access')
        output['acl']='present'
    except OSError as error:
        output['acl']='absent' if error.errno==errno.ENODATA else 'unsupported' if error.errno==errno.ENOTSUP else 'unknown'
except OSError as error:
    output={'state':{errno.ENOENT:'missing',errno.EACCES:'denied',errno.EPERM:'denied',errno.ESTALE:'stale'}.get(error.errno,'unknown')}
except Exception:
    output={'state':'unknown'}
print(json.dumps(output,separators=(',',':')))
'''


def metadata_probe(path, policy):
    """One probe per path/account. A kernel-blocked child retains the lock."""
    descriptor = None
    try:
        directory = LOCK_ROOT + '/kiki-nfs-probes-' + str(os.geteuid())
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return {'state': 'unknown'}
        name = hashlib.sha256(path.encode()).hexdigest() + '.lock'
        descriptor = os.open(directory + '/' + name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            return {'state': 'unknown'}
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'state': 'busy'}
        data = base64.b64encode(json.dumps({'path': path, 'policy': policy}).encode()).decode()
        child = subprocess.Popen([sys.executable, '-c', METADATA_WORKER, data], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(descriptor,), start_new_session=True)
        try:
            stdout, _ = child.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            # Do not wait indefinitely on uninterruptible NFS kernel I/O.
            child.stdout.close()
            child.stderr.close()
            child.poll()
            return {'state': 'timeout'}
        if child.returncode != 0 or len(stdout) > 4096:
            return {'state': 'unknown'}
        return json.loads(stdout)
    except Exception:
        return {'state': 'unknown'}
    finally:
        if descriptor is not None:
            os.close(descriptor)


def network_checks(server, port, version, timeout=3):
    results = []
    try:
        with socket.create_connection((server, port), timeout=timeout):
            pass
        results.append(dict(code='network.nfs_tcp', state='passed'))
    except socket.gaierror:
        results.append(dict(code='network.nfs_tcp', state='failed', reason='dns'))
    except OSError:
        results.append(dict(code='network.nfs_tcp', state='failed', reason='connection'))
    if version == '3':
        for program, code in [('100003', 'network.nfs_rpc'), ('100005', 'network.mountd_rpc')]:
            state, _ = run_readonly(['rpcinfo', '-T', 'tcp', server, program, '3'])
            results.append(dict(code=code, state='passed' if state == 'ok' else 'unknown'))
    elif not version:
        results.append(dict(code='network.rpc_scope', state='unknown'))
    return results


def collect(request):
    kind, target, spec = request['kind'], request['path'], request['nfs']
    if kind not in ('nfs-mount', 'nfs-export') or not isinstance(target, str) or not target.startswith('/') or os.path.normpath(target) != target or any(ord(v) < 32 for v in target):
        return {'error': 'invalid_target'}
    server = spec.get('server') or ('127.0.0.1' if kind == 'nfs-export' else '')
    try:
        ipaddress.ip_address(server)
        valid_server = True
    except ValueError:
        valid_server = bool(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9.])?', server)) and all(label and not label.startswith('-') and not label.endswith('-') for label in server.rstrip('.').split('.'))
    if not valid_server or not isinstance(spec.get('port'), int) or not 1 <= spec['port'] <= 65535:
        return {'error': 'invalid_target'}
    actor = pwd.getpwuid(os.geteuid()).pw_name
    out = dict(kind=kind, path=target, actor=actor, actor_uid=os.geteuid())
    watched = {}

    total_bytes = 0

    def fingerprint(path, state, text):
        if path == '/proc/self/mountinfo':
            text = json.dumps(mount_table(text, target), sort_keys=True)
        return state, hashlib.sha256(text.encode()).hexdigest()

    def read(path):
        nonlocal total_bytes
        state, text = read_file(path)
        total_bytes += len(text.encode())
        if total_bytes > 4 * MAX_BYTES:
            state, text = 'unknown', ''
        watched[path] = fingerprint(path, state, text)
        return state, text

    state, text = read('/proc/self/mountinfo')
    mount_text = text
    out['mounts'] = mount_table(text, target) if state == 'ok' else dict(state='unknown', entries=[])
    if kind == 'nfs-mount':
        state, text = read('/etc/fstab')
        if spec.get('mount_recovery'):
            out['mount_safety'] = mount_safety(request, state, text, mount_text)
        out['config'] = fstab_table(text, target) if state == 'ok' else dict(state=state, entries=[])
        for issue in out['config'].get('issues', []):
            issue['file'] = '/etc/fstab'
    else:
        state, text = read('/etc/exports')
        config = export_table(text, target) if state == 'ok' else dict(state=state, entries=[], issues=[])
        for issue in config.get('issues', []):
            issue['file'] = '/etc/exports'
        try:
            paths = sorted(entry.path for entry in os.scandir('/etc/exports.d') if entry.name.endswith('.exports') and not entry.name.startswith('.'))
        except FileNotFoundError:
            paths = []
        except OSError:
            paths = []
            config['state'] = 'unknown'
        if len(paths) > 64:
            paths = []
            config['state'] = 'unknown'
        for path in paths:
            state, text = read(path)
            part = export_table(text, target) if state == 'ok' else dict(state='unknown', entries=[], issues=[])
            for issue in part.get('issues', []):
                issue['file'] = path if re.fullmatch(r'/etc/exports\.d/[A-Za-z0-9_.-]{1,100}\.exports', path) else '/etc/exports.d/'
            config['entries'].extend(part['entries'])
            config['issues'].extend(part.get('issues', []))
            if part['state'] == 'invalid' or config['state'] == 'invalid':
                config['state'] = 'invalid'
            elif part['state'] != 'ok' or config['state'] == 'unknown':
                config['state'] = 'unknown'
            elif config['state'] == 'missing':
                config['state'] = 'ok'
        out['config'] = bounded_table(config['state'], config['entries'], config['issues'])
        state, text = run_readonly(['exportfs', '-v'])
        out['active_exports'] = export_table(text, target, verbose=True) if state == 'ok' else dict(state='unknown', entries=[])
        state, text = read('/proc/fs/nfsd/threads')
        out['nfsd'] = 'active' if state == 'ok' and text.strip().isdigit() and int(text.strip()) > 0 else 'inactive' if state == 'ok' and text.strip() == '0' else 'unknown'
        state, text = read('/proc/fs/nfsd/versions')
        out['versions'] = [v[1:] for v in text.split() if v.startswith('+') and v[1:] in ('3', '4', '4.0', '4.1', '4.2')] if state == 'ok' else []
    version = spec.get('version', '')
    if not version and kind == 'nfs-mount' and len(out['mounts']['entries']) == 1:
        for option in out['mounts']['entries'][0]['options']:
            if option.startswith(('vers=', 'nfsvers=')):
                version = option.split('=', 1)[1]
    out['network'] = network_checks(server, spec['port'], version, timeout=spec.get('network_timeout_seconds', 3)) if request['expected_state'] != 'unmounted' else []
    can_probe = kind == 'nfs-export'
    if kind == 'nfs-mount' and out['mounts']['state'] == 'ok' and len(out['mounts']['entries']) == 1:
        entry = out['mounts']['entries'][0]
        hosts = [server] + spec.get('server_aliases', [])
        can_probe = entry['fstype'] in ('nfs', 'nfs4') and entry['export_path'] == spec.get('export_path') and any(host_equal(entry['server'], value) for value in hosts)
    out['permissions'] = metadata_probe(target, spec['permissions']) if spec.get('permissions') and can_probe and request['expected_state'] != 'unmounted' else dict(state='not_requested')
    out['node_checks'] = []
    for index, check in enumerate(request.get('checks') or []):
        if check.get('kind') == 'tcp' and check.get('from') == 'node':
            host, port = check['address'].rsplit(':', 1)
            result = network_checks(host.strip('[]'), int(port), '4', timeout=check.get('timeout_seconds', 5))[0]
            out['node_checks'].append(dict(index=index, result=dict(kind='tcp', **{'from': 'node'}, state=result['state'], detail='TCP connection query')))
    changed = False
    for path, before in watched.items():
        state, text = read_file(path)
        if before != fingerprint(path, state, text):
            changed = True
    if kind == 'nfs-export':
        try:
            current_paths = sorted(entry.path for entry in os.scandir('/etc/exports.d') if entry.name.endswith('.exports') and not entry.name.startswith('.'))
        except FileNotFoundError:
            current_paths = []
        except OSError:
            current_paths = None
        if current_paths != paths:
            changed = True
    out['changed'] = changed
    return out


def main():
    signal.alarm(18)
    try:
        request = json.loads(base64.b64decode(sys.argv[1], validate=True))
        result = collect(request)
    except Exception:
        result = {'error': 'nfs_collection_failed'}
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
