"""등록된 로컬 Linux 대상에서 OpenSCAP을 읽기 전용으로 실행하고 XCCDF를 수집한다."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

NS = {'x': 'http://checklists.nist.gov/xccdf/1.2'}
RESULTS = {'pass', 'fail', 'error', 'unknown', 'notapplicable', 'notchecked', 'notselected', 'informational', 'fixed'}

def xml_document(data):
    if len(data) > 32 * 1024 * 1024 or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('XML 외부 엔티티·크기 제한 위반')
    return ET.fromstring(data)

def plain(element):
    return ' '.join(' '.join(element.itertext()).split())[:4000] if element is not None else ''

def parse_results(data, expected_profile):
    root = xml_document(data)
    results = root.findall('.//x:TestResult', NS)
    if len(results) != 1:
        raise ValueError('유일한 XCCDF TestResult가 필요합니다')
    result = results[0]
    profile = result.find('x:profile', NS)
    if profile is None or profile.get('idref') != expected_profile:
        raise ValueError('프로파일 불일치')
    rules = {r.get('id'): r for r in root.findall('.//x:Rule', NS)}
    findings = []
    seen = set()
    for item in result.findall('x:rule-result', NS):
        rule_id = item.get('idref', '')
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,300}', rule_id) or rule_id in seen:
            raise ValueError('규칙 ID 중복 또는 형식 오류')
        seen.add(rule_id)
        outcome = plain(item.find('x:result', NS))
        if outcome not in RESULTS:
            raise ValueError('알 수 없는 규칙 결과')
        # fixed도 실제 재검사 pass로 취급하지 않는다. 이 실행기는 --remediate를 사용하지 않는다.
        outcome = outcome if outcome in RESULTS - {'fixed', 'informational'} else 'unknown'
        rule = rules.get(rule_id)
        severity = item.get('severity') or (rule.get('severity') if rule is not None else 'unknown')
        if severity not in ['info', 'low', 'medium', 'high', 'critical', 'unknown']:
            severity = 'unknown'
        findings.append(dict(id=rule_id, title=plain(rule.find('x:title', NS))[:1000] if rule is not None else rule_id,
                             severity=severity, result=outcome,
                             description=plain(rule.find('x:description', NS)) if rule is not None else '',
                             rationale=plain(rule.find('x:rationale', NS)) if rule is not None else '',
                             recommendation=plain(rule.find('x:fixtext', NS)) if rule is not None else '',
                             evidence=' '.join(plain(m) for m in item.findall('x:message', NS))[:4000]))
    if not findings or len(findings) > 5000:
        raise ValueError('규칙 결과가 없거나 제한을 초과했습니다')
    return findings

def run(config):
    if sys.platform != 'linux' or socket.gethostname() != config['expectedHostname']:
        raise ValueError('등록된 Linux 호스트와 일치하지 않습니다')
    source = Path(config['contentPath'])
    if not source.is_absolute() or source.is_symlink() or not source.is_file() or source.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('신뢰하는 일반 콘텐츠 파일이 필요합니다')
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != config['contentDigest']:
        raise ValueError('검토한 SCAP 콘텐츠 지문이 변경되었습니다')
    content_xml = xml_document(data)
    resources = config.get('resourceDigests', {})
    if not isinstance(resources, dict) or len(resources) > 100:
        raise ValueError('외부 검사 리소스 목록 오류')
    resource_data = {}
    for item in content_xml.iter():
        if not item.tag.endswith('check-content-ref'):
            continue
        href = item.get('href', '')
        if href.startswith('#'):
            continue
        if not re.fullmatch(r'[A-Za-z0-9_.-]+\.xml', href) or href not in resources:
            raise ValueError('검토되지 않은 외부 검사 리소스')
        ref = source.parent / href
        if ref.is_symlink() or ref.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('외부 리소스 크기·링크 제한')
        body = ref.read_bytes()
        if hashlib.sha256(body).hexdigest() != resources[href]:
            raise ValueError('외부 검사 리소스 지문 변경')
        xml_document(body);resource_data[href] = body
    policy_digest = hashlib.sha256(json.dumps({'content': digest, 'resources': resources}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    profile = config['profile']
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,300}', profile):
        raise ValueError('프로파일 형식 오류')
    executable = config.get('oscapPath', '/usr/bin/oscap')
    if executable != '/usr/bin/oscap':
        raise ValueError('고정된 OpenSCAP 실행 경로만 허용됩니다')
    binary_digest = hashlib.sha256(Path(executable).read_bytes()).hexdigest()
    if binary_digest != config['oscapDigest']:
        raise ValueError('검토한 OpenSCAP 바이너리 지문 불일치')
    version = subprocess.run([executable, '--version'], capture_output=True, text=True, timeout=10, check=True).stdout.splitlines()[0]
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix='kiki-oscap-') as directory:
        content_copy = Path(directory) / source.name
        content_copy.write_bytes(data)
        for name, body in resource_data.items():
            (Path(directory) / name).write_bytes(body)
        results = str(Path(directory) / 'results.xml')
        # 네트워크 리소스 자동 다운로드와 remediation은 사용하지 않는다.
        with open(Path(directory) / 'stdout', 'wb') as out, open(Path(directory) / 'stderr', 'wb') as err:
            completed = subprocess.run([executable, 'xccdf', 'eval', '--profile', profile, '--results', results, str(content_copy)],
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=min(int(config.get('timeoutSeconds', 120)), 600))
        if completed.returncode not in (0, 2):
            raise RuntimeError('OpenSCAP 실행 실패: 종료 코드 ' + str(completed.returncode))
        result_data = Path(results).read_bytes()
        findings = parse_results(result_data, profile)
    if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
        raise ValueError('검사 중 콘텐츠가 변경되었습니다')
    if hashlib.sha256(Path(executable).read_bytes()).hexdigest() != binary_digest:
        raise ValueError('검사 중 실행 파일이 변경되었습니다')
    return dict(nodeId=config['nodeId'], hostname=socket.gethostname(), profile=profile, contentDigest=digest, policyDigest=policy_digest, binaryDigest=binary_digest,
                resultDigest=hashlib.sha256(result_data).hexdigest(), tool='openscap', version=version,
                status='completed', exitCode=completed.returncode, startedAt=started,
                completedAt=datetime.datetime.now(datetime.timezone.utc).isoformat(), findings=findings,
                counts={r: sum(f['result'] == r for f in findings) for r in sorted(RESULTS - {'fixed', 'informational'})})

if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError('입력 크기 제한')
        print(json.dumps(run(json.loads(raw))))
    except Exception as error:
        print(json.dumps({'error': str(error)[:300]}))
        sys.exit(1)
