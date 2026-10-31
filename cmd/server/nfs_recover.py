"""One bounded mount only. No mkdir, config edits, remount or unmount."""
import time


def recovery_deadline(request):
    deadline = request.get('not_after')
    return isinstance(deadline, int) and time.time() < deadline <= time.time() + 20


def recover_mount(request):
    if os.geteuid() != 0 or request.get('action') != 'mount' or not recovery_deadline(request):
        return {'error': 'identity_or_deadline'}
    profile = request['profile']
    spec = profile['nfs']
    options = safe_mount_options(spec)
    timeout = spec['mount_recovery']['timeout_seconds']
    if not isinstance(timeout, int) or not 1 <= timeout <= 15:
        return {'error': 'timeout_policy'}
    # One local lock is shared across aliases/controllers and inherited by mount.
    lock_dir = '/tmp/kiki-nfs-mount-recovery-0'
    try:
        os.mkdir(lock_dir, 0o700)
    except FileExistsError:
        pass
    value = os.lstat(lock_dir)
    if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or stat.S_IMODE(value.st_mode) != 0o700:
        return {'error': 'unsafe_lock'}
    key = hashlib.sha256((os.readlink('/proc/self/ns/mnt') + profile['path']).encode()).hexdigest()
    descriptor = os.open(lock_dir + '/' + key + '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        value = os.fstat(descriptor)
        if not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or stat.S_IMODE(value.st_mode) != 0o600:
            return {'error': 'unsafe_lock'}
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'error': 'mount_busy'}
        snapshot = collect(profile)
        safety = snapshot.get('mount_safety', {})
        if snapshot.get('changed') or snapshot.get('error') or safety.get('state') != 'ready' or safety.get('scope_id') != request['scope_id'] or safety.get('target_id') != request['target_id']:
            return {'error': 'preconditions_changed'}
        if not snapshot.get('network') or any(v.get('state') != 'passed' for v in snapshot['network']) or any(v['result']['state'] != 'passed' for v in snapshot.get('node_checks', [])):
            return {'error': 'network_not_ready'}
        for path in ('/usr/bin/mount', '/usr/sbin/mount.nfs'):
            value = os.stat(path)
            if not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or stat.S_IMODE(value.st_mode) & 0o022:
                return {'error': 'unsafe_mount_tool'}
        # Recheck absence, directory identity, complete fstab and scope immediately
        # before spawn. Other privileged mount managers must not own this target.
        state, fstab = read_file('/etc/fstab')
        mount_state, mounts = read_file('/proc/self/mountinfo')
        live = mount_safety(profile, state, fstab, mounts)
        if mount_state != 'ok' or live.get('state') != 'ready' or live.get('scope_id') != request['scope_id'] or live.get('target_id') != request['target_id'] or not recovery_deadline(request):
            return {'error': 'preconditions_changed'}
        host = spec['server']
        source = ('[' + host + ']' if ':' in host else host) + ':' + spec['export_path']
        kind = 'nfs' if spec['version'] == '3' else 'nfs4'
        command = ['/usr/bin/mount', '-n', '--no-canonicalize', '-t', kind, '-o', ','.join(sorted(options) + ['fg', 'retry=0']), '--', source, profile['path']]
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True, pass_fds=(descriptor,), env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.poll()  # Never wait indefinitely for hard kernel I/O.
            return {'error': 'mount_outcome_unknown'}
        if child.returncode != 0:
            return {'error': 'mount_failed'}
        state, text = read_file('/proc/self/mountinfo')
        table = mount_table(text, profile['path'])
        entries = table['entries']
        if state != 'ok' or table['state'] != 'ok' or len(entries) != 1 or entries[0]['fstype'] not in ('nfs', 'nfs4') or not host_equal(entries[0]['server'], host) or entries[0]['export_path'] != spec['export_path']:
            return {'error': 'mount_acknowledgement_unknown'}
        return dict(command_succeeded=True, action='mount', uid=0, scope_id=request['scope_id'], target=profile['path'], mount_id=entries[0]['mount_id'])
    finally:
        os.close(descriptor)


def mount_recovery_main():
    signal.alarm(24)
    try:
        request = json.loads(base64.b64decode(sys.argv[1], validate=True))
        answer = recover_mount(request)
    except Exception:
        answer = {'error': 'mount_execution_unavailable'}
    print(json.dumps(answer, separators=(',', ':')))
