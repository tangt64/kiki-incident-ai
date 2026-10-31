"""Read-only mount plan checks, shared by collection and the bounded executor."""


def safe_mount_options(spec):
    policy = spec.get('mount_recovery') or {}
    values = policy.get('options')
    if not isinstance(values, list) or not 4 <= len(values) <= 24 or spec.get('version') not in ('3', '4.0', '4.1', '4.2') or spec.get('fstab_policy') != 'required':
        raise ValueError('mount_policy')
    seen = {}
    for item in values:
        if not isinstance(item, str):
            raise ValueError('mount_option')
        key, sep, value = item.partition('=')
        key = 'vers' if key == 'nfsvers' else key
        if key in seen:
            raise ValueError('mount_option')
        if not sep:
            if key not in ('rw', 'ro', 'hard', 'nosuid', 'nodev', 'noexec', 'sync', 'nolock', '_netdev'):
                raise ValueError('mount_option')
            value = key
        elif key == 'vers':
            if value != spec['version']:
                raise ValueError('mount_version')
        elif key == 'proto':
            if value != 'tcp':
                raise ValueError('mount_transport')
        elif key not in ('port', 'mountport', 'timeo', 'retrans', 'actimeo', 'rsize', 'wsize') or not value.isascii() or not value.isdigit() or int(value) > 1048576 or int(value) < (0 if key == 'actimeo' else 1) or key in ('port', 'mountport') and int(value) > 65535:
            raise ValueError('mount_option')
        seen[key] = value
    if seen.get('vers') != spec['version'] or seen.get('proto') != 'tcp' or 'hard' not in seen or ('rw' in seen) == ('ro' in seen) or int(seen.get('port', 2049)) != spec.get('port'):
        raise ValueError('mount_policy')
    if spec['version'] == '3' and 'nolock' not in seen:
        raise ValueError('nfs3_lock_daemon_not_managed')
    for item in spec.get('required_options') or []:
        key, sep, value = item.partition('=')
        key = 'vers' if key == 'nfsvers' else key
        if seen.get(key) != (value if sep else key):
            raise ValueError('mount_required_option')
    if any(value in values for value in spec.get('forbidden_options') or []):
        raise ValueError('mount_forbidden_option')
    return {key + '=' + value if key != value else key for key, value in seen.items()}


def mount_safety(request, fstab_state, fstab_text, mount_text):
    spec, target = request['nfs'], request['path']
    result = dict(state='blocked', reason='preconditions')
    try:
        if request['kind'] != 'nfs-mount' or request['expected_state'] != 'mounted' or target == '/' or not target.startswith('/') or os.path.normpath(target) != target:
            return result
        if any(target == path or target.startswith(path + '/') for path in ('/proc', '/sys', '/dev', '/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64')):
            return result
        expected = safe_mount_options(spec)
        table = fstab_table(fstab_text, target)
        if fstab_state != 'ok' or table['state'] != 'ok' or len(table['entries']) != 1:
            return dict(result, reason='fstab')
        entry = table['entries'][0]
        actual = {value.replace('nfsvers=', 'vers=', 1) if value.startswith('nfsvers=') else value for value in entry['options']}
        if entry['unsupported'] or entry['conflict'] or entry['fstype'] not in ('nfs', 'nfs4') or spec['version'] == '3' and entry['fstype'] != 'nfs' or not host_equal(entry['server'], spec['server']) or entry['export_path'] != spec['export_path'] or actual != expected:
            return dict(result, reason='fstab')
        config_stat = os.lstat('/etc/fstab')
        if not stat.S_ISREG(config_stat.st_mode) or config_stat.st_uid != 0 or stat.S_IMODE(config_stat.st_mode) & 0o022:
            return dict(result, reason='unsafe_fstab')
        boot_state, boot = read_file('/proc/sys/kernel/random/boot_id')
        namespace = os.readlink('/proc/self/ns/mnt')
        if boot_state != 'ok' or not re.fullmatch(r'[0-9a-f-]{36}\s*', boot) or not re.fullmatch(r'mnt:\[\d+\]', namespace):
            return dict(result, reason='namespace')
        identity = json.dumps([boot.strip(), namespace, hashlib.sha256(fstab_text.encode()).hexdigest(), target, spec['server'], spec['export_path'], sorted(expected)], separators=(',', ':'))
        result['scope_id'] = 'nfs-mount-scope-' + hashlib.sha256(identity.encode()).hexdigest()
        mounts = mount_table(mount_text, target)
        if mounts['state'] != 'ok':
            return dict(result, reason='mount_table')
        if mounts['entries']:
            return dict(result, state='mounted', reason='occupied')
        # Inspect only local parents: never traverse an underlying NFS/autofs.
        covering = []
        for line in mount_text.splitlines():
            fields = line.split()
            index = fields.index('-')
            path, kind = unescape(fields[4]), fields[index + 1]
            if path.startswith(target + '/'):
                return dict(result, reason='descendant_mount')
            if path == '/' or target.startswith(path + '/'):
                covering.append((len(path), kind))
        if not covering or max(covering)[1] not in ('ext4', 'xfs', 'btrfs', 'tmpfs', 'overlay'):
            return dict(result, reason='nonlocal_parent')
        current = '/'
        value = os.lstat(current)
        if value.st_uid != 0 or stat.S_IMODE(value.st_mode) & 0o022:
            return dict(result, reason='unsafe_parent')
        for part in target.strip('/').split('/'):
            current = os.path.join(current, part)
            value = os.lstat(current)
            if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or stat.S_IMODE(value.st_mode) & 0o022:
                return dict(result, reason='unsafe_directory')
        with os.scandir(target) as entries:
            if next(entries, None) is not None:
                return dict(result, reason='nonempty_directory')
        result.update(state='ready', reason='', target_id=hashlib.sha256(('%s:%s' % (value.st_dev, value.st_ino)).encode()).hexdigest())
        return result
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return result
