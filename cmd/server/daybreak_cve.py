"""설치 OS 패키지를 Trivy의 로컬 취약점 DB와 대조한다. 패키지를 변경하지 않는다."""
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import tempfile

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
MAX_ROWS = 200
MAX_REPORT = 64 * 1024 * 1024


def cve_unavailable(state, reason):
    return dict(state=state, reason=reason, scanner='trivy', vulnerabilities=[], total=0,
                by_severity={}, package_count=0, truncated=False)


def normalize_cves(report, version, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    db = version.get('VulnerabilityDB') or {}
    updated = db.get('UpdatedAt', '')
    try:
        if not isinstance(updated, str):
            raise ValueError('missing timestamp')
        # Rocky 9's Python 3.9 accepts microseconds, while Trivy emits nanoseconds.
        compatible = re.sub(r'(\.\d{6})\d+(?=Z|[+-]\d\d:\d\d$)', r'\1', updated)
        stamp = datetime.datetime.fromisoformat(compatible.replace('Z', '+00:00'))
        age = (now - stamp).total_seconds()
    except (ValueError, TypeError):
        return cve_unavailable('stale', 'DB 기준 시각 확인 불가 · 캐시 메타데이터를 확인하세요.')
    if age < -300 or age > 72 * 3600:
        reason = ('DB 시각이 미래입니다. 노드 시계를 확인하세요.' if age < 0
                  else 'DB 기준 시각이 72시간을 초과했습니다. DB를 갱신하고 재검사하세요.')
        return dict(cve_unavailable('stale', reason), db_updated_at=updated)
    if report.get('SchemaVersion') != 2:
        raise ValueError('unsupported report schema')
    operating = (report.get('Metadata') or {}).get('OS') or {}
    results = report.get('Results') or []
    packages, rows = set(), {}
    for result in results:
        if result.get('Class') != 'os-pkgs':
            continue
        for pkg in result.get('Packages') or []:
            if pkg.get('Name') and pkg.get('Version'):
                packages.add((pkg['Name'], pkg['Version']))
        for v in result.get('Vulnerabilities') or []:
            ident, package, installed = v.get('VulnerabilityID', ''), v.get('PkgName', ''), v.get('InstalledVersion', '')
            # CVE 식별자가 없는 별도 보안 권고를 CVE 번호로 바꾸지 않는다.
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', ident):
                continue
            if not package or not installed:
                raise ValueError('missing package identity')
            severity = v.get('Severity', 'UNKNOWN')
            if severity not in SEVERITIES:
                severity = 'UNKNOWN'
            fixed = v.get('FixedVersion') or ''
            source = v.get('DataSource') or {}
            row = dict(cve=ident, package=package[:200], installed_version=installed[:200],
                       fixed_version=str(fixed)[:200], fix_available=bool(fixed), severity=severity,
                       title=str(v.get('Title') or ident)[:300], source=str(source.get('Name') or v.get('SeveritySource') or 'trivy-db')[:160],
                       status=str(v.get('Status') or 'unknown')[:80])
            key = (ident, package, installed)
            old = rows.get(key)
            if old and old != row:
                raise ValueError('conflicting vulnerability records')
            rows[key] = row
    if not operating.get('Family') or not packages:
        return dict(cve_unavailable('unsupported', '지원 OS 또는 설치 패키지 목록을 확인할 수 없습니다.'), db_updated_at=updated)
    ordered = sorted(rows.values(), key=lambda v: (SEVERITIES.index(v['severity']), v['cve'], v['package'], v['installed_version']))
    counts = {s: sum(v['severity'] == s for v in ordered) for s in SEVERITIES}
    state = 'unsupported' if operating.get('EOSL') else 'complete'
    return dict(state=state, reason='지원 종료 OS입니다. DB 탐지 범위가 제한될 수 있습니다.' if state != 'complete' else '',
                scanner='trivy', scanner_version=str(version.get('Version', ''))[:80], db_updated_at=updated,
                os_family=str(operating['Family'])[:80], os_version=str(operating.get('Name', ''))[:80],
                package_count=len(packages), total=len(ordered), by_severity=counts,
                truncated=len(ordered) > MAX_ROWS, vulnerabilities=ordered[:MAX_ROWS])


def db_update_status():
    """유닛에서 확인한 저장소와 실행 결과만 보고한다."""
    props = ('LoadState', 'Environment', 'EnvironmentFiles', 'PassEnvironment', 'UnsetEnvironment',
             'NeedDaemonReload', 'ActiveState', 'Result', 'ExecMainExitTimestamp')
    try:
        proc = subprocess.run(['/usr/bin/systemctl', 'show', '--property=' + ','.join(props),
                               'kiki-daybreak-cve-db.service'], capture_output=True, check=True,
                              timeout=4, env={'LC_ALL': 'C', 'TZ': 'UTC', 'PATH': '/usr/bin:/bin'})
        values = dict(line.split('=', 1) for line in proc.stdout.decode().splitlines() if '=' in line)
        if values.get('LoadState') != 'loaded':
            return {'state': 'unknown'}
        repository = 'default'
        if 'TRIVY_DB_REPOSITORY' not in shlex.split(values.get('UnsetEnvironment', '')):
            refs = [v.partition('=')[2] for v in shlex.split(values.get('Environment', ''))
                    if v.startswith('TRIVY_DB_REPOSITORY=')]
            if values.get('EnvironmentFiles') or 'TRIVY_DB_REPOSITORY' in values.get('PassEnvironment', '').split():
                repository = 'unknown'
            elif refs:
                ref = refs[-1]
                repository = ref if len(ref) <= 512 and re.fullmatch(
                    r'[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+(?::[A-Za-z0-9_.-]+)?', ref) else 'unknown'
        ended = values.get('ExecMainExitTimestamp', '')
        if ended in ('n/a', '0'):
            ended = ''
        state = 'unknown'
        if values.get('ActiveState') == 'activating':
            state = 'running'
        elif values.get('ActiveState') == 'failed' or values.get('Result') not in ('success', '', None):
            state = 'failed'
        elif ended and values.get('Result') == 'success':
            state = 'success'
        return dict(repository=repository, state=state, finished_at=ended,
                    reload_pending=values.get('NeedDaemonReload') == 'yes')
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'state': 'unknown'}


def collect_cves(scanner_path=None, cache_dir='/var/cache/kiki-daybreak/trivy'):
    # 별도 로컬 검증 실행기만 임시 경로를 전달한다. 웹 요청에는 이 인자를 노출하지 않는다.
    candidates = (scanner_path,) if scanner_path else ('/usr/local/bin/trivy', '/usr/bin/trivy')
    scanner = next((p for p in candidates if PurePosixPath(p).is_absolute() and os.path.isfile(p) and os.access(p, os.X_OK)), None)
    if not scanner:
        return cve_unavailable('unavailable', 'Trivy가 설치되지 않았습니다. 관리자가 검사기와 로컬 DB를 준비해야 합니다.')
    # 사용자 홈의 설정·ignore 파일과 TRIVY_* 환경변수를 검사에 섞지 않는다.
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root', 'GOMEMLIMIT': '192MiB', 'GOMAXPROCS': '1'}
    if not PurePosixPath(cache_dir).is_absolute():
        return cve_unavailable('error', '검사 캐시는 절대 경로가 필요합니다.')
    prefix = ([] if os.geteuid() == 0 else ['/usr/bin/sudo', '-n']) + [scanner, '--cache-dir', cache_dir]
    db_updated_at = ''
    phase = 'DB 메타데이터 조회'
    try:
        meta = subprocess.run(prefix + ['version', '--format', 'json'], env=env, cwd='/', capture_output=True, timeout=10, check=True)
        if len(meta.stdout) > 65536:
            raise ValueError('version size')
        version = json.loads(meta.stdout)
        # DB 시각부터 검사해 오래된 DB로 얻은 빈 목록이 안전으로 표시되지 않게 한다.
        check = normalize_cves({'SchemaVersion': 2}, version)
        if check['state'] == 'stale':
            return check
        db_updated_at = check.get('db_updated_at', '')
        phase = '설치 패키지 검사'
        with tempfile.TemporaryDirectory(prefix='kiki-daybreak-cve-') as tmp:
            output = Path(tmp) / 'report.json'
            output.touch(mode=0o600)
            args = prefix + ['rootfs', '--config', '/dev/null', '--ignorefile', '/dev/null',
                     '--skip-db-update', '--offline-scan', '--skip-version-check', '--scanners', 'vuln',
                     '--pkg-types', 'os', '--list-all-pkgs', '--format', 'json', '--exit-code', '0',
                     '--timeout', '120s', '--output', str(output)]
            for directory in ('/proc', '/sys', '/dev', '/run', '/tmp', '/var/tmp', '/var/cache', '/var/lib/containers', '/var/lib/docker', '/var/lib/kubelet', '/home', '/root', '/mnt', '/media'):
                args += ['--skip-dirs', directory]
            subprocess.run(args + ['/'], env=env, cwd='/', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=130, check=True)
            if output.stat().st_size > MAX_REPORT:
                raise ValueError('report size')
            return normalize_cves(json.loads(output.read_text(encoding='utf-8')), version)
    except subprocess.TimeoutExpired:
        reason = phase + ' 시간이 초과되었습니다.'
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError):
        reason = phase + ' 실패 · 실행 권한과 캐시를 확인하세요.'
    if not db_updated_at:
        # Trivy 자체가 응답하지 않아도 현재 권한으로 읽을 수 있는 DB 기준 시각은 보존한다.
        try:
            with (Path(cache_dir) / 'db' / 'metadata.json').open('rb') as stream:
                metadata = json.loads(stream.read(65536))
            check = normalize_cves({'SchemaVersion': 2}, {'VulnerabilityDB': metadata})
            db_updated_at = check.get('db_updated_at', '')
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    return dict(cve_unavailable('error', reason), db_updated_at=db_updated_at)
