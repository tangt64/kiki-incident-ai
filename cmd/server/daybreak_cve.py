"""설치 OS 패키지를 Trivy의 로컬 취약점 DB와 대조한다. 패키지를 변경하지 않는다."""
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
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
        if age < -300 or age > 72 * 3600:
            raise ValueError('stale')
    except (ValueError, TypeError):
        return cve_unavailable('stale', '취약점 DB 시각이 없거나 72시간을 초과했습니다. DB 갱신 후 재검사하세요.')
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
        return cve_unavailable('unsupported', '지원 OS 또는 설치 패키지 목록을 확인할 수 없습니다. 미검사를 정상으로 간주하지 않습니다.')
    ordered = sorted(rows.values(), key=lambda v: (SEVERITIES.index(v['severity']), v['cve'], v['package'], v['installed_version']))
    counts = {s: sum(v['severity'] == s for v in ordered) for s in SEVERITIES}
    state = 'unsupported' if operating.get('EOSL') else 'complete'
    return dict(state=state, reason='지원 종료 OS입니다. DB 탐지 범위가 제한될 수 있습니다.' if state != 'complete' else '',
                scanner='trivy', scanner_version=str(version.get('Version', ''))[:80], db_updated_at=updated,
                os_family=str(operating['Family'])[:80], os_version=str(operating.get('Name', ''))[:80],
                package_count=len(packages), total=len(ordered), by_severity=counts,
                truncated=len(ordered) > MAX_ROWS, vulnerabilities=ordered[:MAX_ROWS])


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
    try:
        meta = subprocess.run(prefix + ['version', '--format', 'json'], env=env, cwd='/', capture_output=True, timeout=10, check=True)
        if len(meta.stdout) > 65536:
            raise ValueError('version size')
        version = json.loads(meta.stdout)
        # DB 시각부터 검사해 오래된 DB로 얻은 빈 목록이 안전으로 표시되지 않게 한다.
        check = normalize_cves({'SchemaVersion': 2}, version)
        if check['state'] == 'stale':
            return check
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
        return cve_unavailable('error', 'CVE 검사 시간이 초과되었습니다. 이전 결과를 현재 정상으로 표시하지 않습니다.')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError):
        return cve_unavailable('error', 'CVE 검사 실패: 실행 권한·DB·지원 버전·패키지 DB를 확인하세요.')
