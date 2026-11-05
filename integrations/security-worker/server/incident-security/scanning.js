import { spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { readFile, writeFile, rename, mkdir, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeReport, TOOL_IDS } from './contract.js';
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const scanID = /^scan-[a-f0-9]{24}$/;
const digest = /^[a-f0-9]{64}$/;
const script = fileURLToPath(new URL('../../openscap_scan.py', import.meta.url));
export const policyDigestFor = target => createHash('sha256').update(JSON.stringify({ content: target.contentDigest, resources: Object.fromEntries(Object.entries(target.resourceDigests || {}).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) })).digest('hex');
async function atomic(file, value) {
  const temp = file + '.' + randomBytes(8).toString('hex') + '.tmp';
  await writeFile(temp, JSON.stringify(value), { mode: 0o600, flag: 'wx' });
  await rename(temp, file);
}
export function commandFor(target) {
  if (target.transport === 'local') return ['/usr/bin/python3', [script]];
  if (target.transport === 'podman' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$/.test(target.container || ''))
    return ['podman', ['exec', '-i', target.container, '/usr/bin/python3', '/opt/kiki/openscap_scan.py']];
  if (target.transport === 'ssh' && identifier.test(target.host || '') && /^[a-z_][a-z0-9_-]{0,31}$/.test(target.user || '') && Number.isInteger(target.port) && target.port > 0 && target.port <= 65535 && path.posix.isAbsolute(target.identityFile || '') && path.posix.isAbsolute(target.knownHostsFile || '') && (target.useSudo === undefined || typeof target.useSudo === 'boolean')) {
    const remote = (target.useSudo ? '/usr/bin/sudo -n ' : '') + '/usr/bin/python3 /opt/kiki/openscap_scan.py';
    return ['/usr/bin/ssh', ['-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10', '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no', '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none', '-F', '/dev/null', '-o', 'UserKnownHostsFile=' + target.knownHostsFile, '-i', target.identityFile, '-p', String(target.port), target.user + '@' + target.host, remote]];
  }
  throw Error('REGISTERED_TRANSPORT_REQUIRED');
}
export function executeScanner(target) {
  const [exe, args] = commandFor(target);
  return new Promise((resolve, reject) => {
    const child = spawn(exe, args, { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '', size = 0, stopped = false;
    const stop = error => { if (!stopped) { stopped = true; child.kill(); reject(error); } };
    const timer = setTimeout(() => stop(Error('SCAN_TIMEOUT')), (target.timeoutSeconds + 15) * 1000);
    child.stdout.on('data', data => { size += data.length; if (size > 16 * 1024 * 1024) stop(Error('SCAN_OUTPUT_LIMIT')); else output += data; });
    child.stderr.resume();
    child.on('error', error => { clearTimeout(timer); stop(error); });
    child.stdin.on('error', () => {});
    child.on('close', code => {
      clearTimeout(timer); if (stopped) return;
      try { const value = JSON.parse(output); if (code !== 0) throw Error(value.error || 'SCAN_FAILED'); resolve(value); }
      catch (error) { reject(error); }
    });
    child.stdin.end(JSON.stringify(target));
  });
}
export async function createScanService({ root, catalog = { targets: [] }, reportFile, enabled = false, runner = executeScanner }) {
  if (!path.isAbsolute(root) || !path.isAbsolute(reportFile) || !Array.isArray(catalog.targets) || catalog.targets.length > 10000) throw Error('INVALID_SCAN_CONFIG');
  const targets = new Map();
  for (const raw of catalog.targets) {
    const t = { ...raw, timeoutSeconds: raw.timeoutSeconds ?? 120 };
    if (!identifier.test(t.nodeId || '') || targets.has(t.nodeId) || !identifier.test(t.expectedHostname || '') || !digest.test(t.contentDigest || '') || !digest.test(t.oscapDigest || '') || !path.posix.isAbsolute(t.contentPath || '') || !/^[A-Za-z0-9_.:-]{1,300}$/.test(t.profile || '') || !Number.isInteger(t.timeoutSeconds) || t.timeoutSeconds < 1 || t.timeoutSeconds > 600) throw Error('INVALID_SCAN_TARGET');
    commandFor(t); targets.set(t.nodeId, Object.freeze(t));
    if (Object.entries(t.resourceDigests || {}).some(([name, value]) => !/^[A-Za-z0-9_.-]+\.xml$/.test(name) || !digest.test(value))) throw Error('INVALID_SCAN_RESOURCE');
  }
  await mkdir(root, { recursive: true, mode: 0o700 });
  await mkdir(path.dirname(reportFile), { recursive: true, mode: 0o700 });
  const jobs = new Map(), busy = new Set(); let active = 0;
  for (const file of await readdir(root)) {
    if (!file.endsWith('.json') || !scanID.test(file.slice(0, -5))) continue;
    if (jobs.size >= 2000) throw Error('SCAN_HISTORY_LIMIT');
    const job = JSON.parse(await readFile(path.join(root, file), 'utf8'));
    if (job.id !== file.slice(0, -5)) throw Error('INVALID_SCAN_STATE');
    if (job.status === 'running') { job.status = 'failed'; job.error = 'WORKER_RESTARTED'; await atomic(path.join(root, file), job); }
    jobs.set(job.id, job);
  }
  let publication = Promise.resolve();
  async function publish() {
    const latest = new Map();
    for (const job of jobs.values()) if (job.status === 'completed' && (!latest.has(job.nodeId) || latest.get(job.nodeId).completedAt < job.completedAt)) latest.set(job.nodeId, job);
    const values = [...latest.values()]; if (!values.length) return;
    const report = { schemaVersion: 2, reportId: 'openscap-' + randomBytes(12).toString('hex'), observedAt: new Date().toISOString(), pilotNode: values[0].nodeId,
      nodes: values.map(s => ({ id: s.nodeId, observedAt: s.completedAt, tools: TOOL_IDS.map(id => ({ id, installation: id === 'openscap' ? 'installed' : 'not-installed', version: id === 'openscap' ? s.version : null, signature: 'unknown', integrity: id === 'openscap' ? 'sha256-pinned' : 'unknown', binaryDigest: id === 'openscap' ? s.binaryDigest : null })) })),
      scans: values.map(s => ({ ...s, tool: 'openscap', scope: 'host-rules', targetLabel: s.hostname })), scopeNote: '등록된 콘텐츠·프로파일의 읽기 전용 OpenSCAP 검사. 패키지 전체 CVE 또는 자동 조치가 아닙니다.', limits: { cpuQuotaPercent: 0, memoryMaxMiB: 0, runtimeMaxSeconds: 600 } };
    normalizeReport(report); await atomic(reportFile, report);
  }
  return {
    list: (offset = 0, limit = 25) => {
      if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(limit) || limit < 1 || limit > 50) throw Error('INVALID_HISTORY_PAGE');
      const sorted = [...jobs.values()].sort((a,b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));
      return { total: sorted.length, offset, limit, jobs: sorted.slice(offset,offset+limit).map(j => ({ id:j.id,nodeId:j.nodeId,profile:j.profile,status:j.status,createdAt:j.createdAt,completedAt:j.completedAt,counts:j.counts,error:j.error })) };
    },
    targets: () => ({ enabled, targets: [...targets.values()].map(t => ({ nodeId: t.nodeId, profile: t.profile, transport: t.transport })) }),
    get: id => { if (!scanID.test(id)) throw Error('INVALID_SCAN_ID'); const j = jobs.get(id); if (!j) throw Error('SCAN_NOT_FOUND'); return structuredClone(j); },
    async start(input) {
      if (!enabled) throw Error('SCANNING_DISABLED');
      if (!input || Object.keys(input).some(k => k !== 'nodeId') || !targets.has(input.nodeId)) throw Error('REGISTERED_SCAN_TARGET_REQUIRED');
      if (active >= 2 || busy.has(input.nodeId)) throw Error('SCAN_BUSY');
      if (jobs.size >= 2000) throw Error('SCAN_HISTORY_LIMIT');
      const target = targets.get(input.nodeId), id = 'scan-' + randomBytes(12).toString('hex');
      const job = { id, nodeId: input.nodeId, status: 'running', profile: target.profile, createdAt: new Date().toISOString() };
      busy.add(job.nodeId); active++; jobs.set(id, job);
      try { await atomic(path.join(root, id + '.json'), job); } catch (e) { busy.delete(job.nodeId); active--; jobs.delete(id); throw e; }
      Promise.resolve().then(() => runner(target)).then(async result => {
        if (result.nodeId !== target.nodeId || result.hostname !== target.expectedHostname || result.profile !== target.profile || result.contentDigest !== target.contentDigest || result.policyDigest !== policyDigestFor(target) || result.binaryDigest !== target.oscapDigest || result.status !== 'completed' || ![0, 2].includes(result.exitCode) || !digest.test(result.resultDigest || '') || !Array.isArray(result.findings) || !result.findings.length) throw Error('SCAN_SCOPE_MISMATCH');
        const probe = {schemaVersion:2,reportId:'probe',observedAt:new Date().toISOString(),pilotNode:result.nodeId,nodes:[{id:result.nodeId,observedAt:result.completedAt,tools:TOOL_IDS.map(id=>({id,installation:id==='openscap'?'installed':'not-installed',version:id==='openscap'?result.version:null,signature:'unknown',integrity:id==='openscap'?'sha256-pinned':'unknown',binaryDigest:id==='openscap'?result.binaryDigest:null}))}],scans:[{...result,id,scope:'host-rules',targetLabel:result.hostname}],scopeNote:'validated scan',limits:{cpuQuotaPercent:0,memoryMaxMiB:0,runtimeMaxSeconds:600}};
        normalizeReport(probe);
        Object.assign(job, result, { id }); await atomic(path.join(root, id + '.json'), job);
        publication = publication.catch(() => {}).then(publish); await publication;
      }).catch(async error => { job.status = 'failed'; job.error = String(error.message || 'SCAN_FAILED').slice(0, 300); await atomic(path.join(root, id + '.json'), job); })
        .finally(() => { busy.delete(job.nodeId); active--; }).catch(() => {});
      return { id, nodeId: job.nodeId, status: 'running' };
    },
  };
}
