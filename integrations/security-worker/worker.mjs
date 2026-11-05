import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { readdir, readFile, lstat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileStore, readPrivateJson } from './server/incident-security/patch-store.js';
import { patchView, validatePlan, digest } from './server/incident-security/patching.js';
import { bundleDriver } from './deploy/security-patching/bundle-driver.mjs';
import { readInspection } from './server/incident-security/reader.js';
import { createScanService } from './server/incident-security/scanning.js';

const identifier = /^patch-[a-zA-Z0-9-]{1,60}$/;
const cli = fileURLToPath(new URL('./deploy/security-patching/cli.mjs', import.meta.url));
const equal = (a, b) => typeof a === 'string' && typeof b === 'string' && Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const validToken = v => typeof v === 'string' && /^[a-zA-Z0-9_-]{32,256}$/.test(v);
const text = v => typeof v === 'string' && v.trim().length > 0 && v.length <= 300 && !/[\x00-\x1f]/.test(v);
function controllerView(job){const view=patchView(job);view.targets=view.targets?.map(t=>{const original=job.plan.targets.find(p=>p.id===t.id);return {...t,nodeId:original.nodeId,workKeyDigest:original.workKeyDigest}});return view;}
function boundNodes(job){return job.plan.targets.every(t=>typeof t.nodeId==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(t.nodeId)&&/^[a-f0-9]{64}$/.test(t.workKeyDigest||''));}
export function patchedRuntime(version=process.versions.node){const [major,minor,patch]=version.split('.').map(Number);return major===22&&(minor>23||minor===23&&patch>=4)||major===24&&(minor>22||minor===22&&patch>=2)||major===26&&(minor>12||minor===12&&patch>=1);}
export async function verifyOriginalJob(job,driver){const p=validatePlan(job.plan,Date.now(),true);if(job.planHash!==digest(p)||!['approved','awaiting-approval'].includes(job.status)||job.results.length||driver.mode!=='operator'||driver.recipeDigest!==p.recipeDigest)throw Error('ORIGINAL_STATE_REVIEW_REQUIRED');for(const t of p.targets){const s=await driver.inspect(t);if(s.resourceId!==t.id||s.artifact!==t.current||s.inventoryDigest!==t.inventoryDigest||!s.healthy||!s.quiescent||digest(s.policy)!==digest(p.policy)||await driver.verify(t,t.current,t.checks)!==true)throw Error('ORIGINAL_STATE_NOT_VERIFIED');}return{verifiedOriginal:true,planHash:job.planHash};}
export function createWorker({ root, readToken, controlToken, driverFiles = {}, executeEnabled = false, inspectionFile, runCLI, scanCatalog, scanningEnabled = false } = {}) {
  if (!path.isAbsolute(root || '') || !validToken(readToken) || !validToken(controlToken) || equal(readToken, controlToken)) throw Error('INVALID_WORKER_CONFIG');
  if(executeEnabled&&(!patchedRuntime()||process.platform!=='linux'))throw Error('PATCHED_LINUX_RUNTIME_REQUIRED');
  const store = fileStore(path.join(root, 'jobs'));
  if (scanCatalog && !inspectionFile) inspectionFile = path.join(root, 'inspection.json');
  const scanner = scanCatalog ? createScanService({ root: path.join(root, 'scans'), catalog: scanCatalog, reportFile: inspectionFile, enabled: scanningEnabled }) : null;
  // 초기화 실패를 처리되지 않은 Promise rejection으로 남기지 않는다.
  scanner?.catch(() => {});
  const run = runCLI || (async args => promisify(execFile)(process.execPath, [cli, ...args], {
    encoding: 'utf8', timeout: 1800000, maxBuffer: 2 * 1024 * 1024, windowsHide: true,
    env: { PATH: process.env.PATH, HOME: process.env.HOME, SystemRoot: process.env.SystemRoot },
  }));
  async function latest() {
    let names; try { names = await readdir(path.join(root, 'jobs')); } catch(e) { if (e.code === 'ENOENT') return patchView(null); throw e; }
    const jobs = names.filter(n => n.endsWith('.json') && identifier.test(n.slice(0, -5)));
    if (jobs.length > 1000) throw Error('JOB_LIMIT');
    const rows = await Promise.all(jobs.map(async name => ({ name, modified: (await lstat(path.join(root, 'jobs', name))).mtimeMs })));
    rows.sort((a, b) => b.modified - a.modified);
    return rows.length ? controllerView(await store.read(rows[0].name.slice(0, -5))) : patchView(null);
  }
  return http.createServer(async (req, res) => {
    const send = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(value)); };
    try {
      const token = req.headers.authorization?.replace(/^Bearer /, ''), control = equal(token, controlToken), read = control || equal(token, readToken);
      if (!read) return send(401, { error: 'AUTH_REQUIRED' });
      if (req.headers.origin) return send(403, { error: 'SERVER_CLIENT_REQUIRED' });
      const url = new URL(req.url, 'http://worker.invalid');
      const scanHistory = url.pathname === '/v1/openscap/scans' && req.method === 'GET';
      if (url.search && !scanHistory) return send(400, { error: 'QUERY_NOT_ALLOWED' });
      if (scanHistory) {
        const params = url.searchParams;
        if ([...params.keys()].some(k => !['offset','limit'].includes(k)) || [...params.keys()].some(k => params.getAll(k).length !== 1) || !/^\d{1,6}$/.test(params.get('offset') || '0') || !/^\d{1,2}$/.test(params.get('limit') || '25')) return send(400,{error:'INVALID_HISTORY_PAGE'});
        const offset=Number(params.get('offset') || 0),limit=Number(params.get('limit') || 25);
        if(offset>100000||limit<1||limit>50)return send(400,{error:'INVALID_HISTORY_PAGE'});
        return send(200, scanner ? (await scanner).list(offset,limit) : {total:0,offset,limit,jobs:[]});
      }
      if (url.pathname === '/v1/openscap/targets' && req.method === 'GET')
        return send(200, scanner ? (await scanner).targets() : { enabled: false, targets: [] });
      const scanMatch = /^\/v1\/openscap\/scans(?:\/(scan-[a-f0-9]{24}))?$/.exec(url.pathname);
      if (scanMatch) {
        if (!scanner) return send(409, { error: 'SCANNING_NOT_CONFIGURED' });
        if (req.method === 'GET' && scanMatch[1]) return send(200, (await scanner).get(scanMatch[1]));
        if (req.method !== 'POST' || scanMatch[1]) return send(405, { error: 'METHOD_NOT_ALLOWED' });
        if (!control) return send(403, { error: 'CONTROL_SCOPE_REQUIRED' });
        let body = ''; for await (const b of req) { body += b; if (Buffer.byteLength(body) > 1024) return send(413, { error: 'BODY_LIMIT' }); }
        return send(202, await (await scanner).start(JSON.parse(body)));
      }
      if(req.method==='GET'&&url.pathname==='/v1/capabilities')return send(200,{schemaVersion:1,executionEnabled:executeEnabled,manualApproval:true});
      if (req.method === 'GET' && url.pathname === '/v1/inspection') return send(200, await readInspection(inspectionFile));
      if (req.method === 'GET' && url.pathname === '/v1/patches/latest') return send(200, await latest());
      const match = /^\/v1\/patches\/(patch-[a-zA-Z0-9-]{1,60})(?:\/(approval|apply|rollback|verify-original))?$/.exec(url.pathname);
      if (!match) return send(404, { error: 'NOT_FOUND' });
      const [, id, operation] = match;
      if (req.method === 'GET' && !operation) return send(200, controllerView(await store.read(id)));
      if (req.method !== 'POST' || !operation) return send(405, { error: 'METHOD_NOT_ALLOWED' });
      if (!control) return send(403, { error: 'CONTROL_SCOPE_REQUIRED' });
      let raw = ''; for await (const b of req) { raw += b; if (Buffer.byteLength(raw) > 8192) return send(413, { error: 'BODY_LIMIT' }); }
      let input; try { input = JSON.parse(raw); } catch { return send(400, { error: 'INVALID_JSON' }); }
      if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k => !['planHash', 'actor', 'reason', 'action', 'receiptId'].includes(k))) return send(400, { error: 'INVALID_SCHEMA' });
      const job = await store.read(id);
      if (input.planHash !== job.planHash) return send(409, { error: 'PLAN_CHANGED' });
      if(!boundNodes(job))return send(409,{error:'SIGNED_NODE_SCOPE_REQUIRED'});
      if(operation==='verify-original'){
        if(!patchedRuntime()||process.platform!=='linux')return send(409,{error:'PATCHED_LINUX_RUNTIME_REQUIRED'});
        const driverFile=driverFiles[id];if(!driverFile||!path.isAbsolute(driverFile))return send(409,{error:'RECIPE_NOT_REGISTERED'});
        return send(200,await store.locked(async()=>{const latest=await store.read(id);const driver=await bundleDriver(await readPrivateJson(driverFile),path.dirname(driverFile));return verifyOriginalJob(latest,driver);}));
      }
      if (operation === 'approval') {
        if (!['apply', 'rollback'].includes(input.action) || !text(input.actor) || !text(input.reason)) return send(400, { error: 'APPROVAL_FIELDS_REQUIRED' });
        await run([input.action === 'apply' ? 'approve' : 'rollback-approve', root, id, input.actor, input.reason]);
        const receipt = await store.read(id + (input.action === 'apply' ? '.approval' : '.rollback-approval'));
        return send(200, { job: controllerView(await store.read(id)), receipt: { id:receipt.id, action: receipt.action, expiresAt: receipt.expiresAt } });
      }
      if (!executeEnabled || process.platform !== 'linux') return send(403, { error: 'EXECUTION_DISABLED' });
      const receipt=await store.read(id+(operation==='apply'?'.approval':'.rollback-approval'));
      if(input.receiptId!==receipt.id)return send(409,{error:'APPROVAL_RECEIPT_CHANGED'});
      const driver = driverFiles[id];
      if (!driver || !path.isAbsolute(driver)) return send(409, { error: 'RECIPE_NOT_REGISTERED' });
      await run([operation, root, id, driver, '--execute-approved-operator-job']);
      return send(200, controllerView(await store.read(id)));
    } catch(e) { return send(e.code === 'ENOENT' ? 404 : 409, { error: 'WORKER_OPERATION_STOPPED' }); }
  });
}
async function secret(file) {
  if (!file || !path.isAbsolute(file)) throw Error('PRIVATE_TOKEN_FILE_REQUIRED');
  const stat = await lstat(file); if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 || (process.platform === 'linux' && (stat.mode & 0o077))) throw Error('PRIVATE_TOKEN_FILE_REQUIRED');
  return (await readFile(file, 'utf8')).trim();
}
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const root = process.env.SECURITY_WORKER_ROOT, configFile = process.env.SECURITY_WORKER_DRIVER_MAP_FILE;
  const drivers = configFile ? JSON.parse(await readFile(configFile, 'utf8')) : {};
  const catalogFile = process.env.SECURITY_OPENSCAP_CATALOG_FILE;
  const scanCatalog = catalogFile ? await readPrivateJson(catalogFile) : undefined;
  const server = createWorker({ root, readToken: await secret(process.env.SECURITY_WORKER_READ_TOKEN_FILE), controlToken: await secret(process.env.SECURITY_WORKER_CONTROL_TOKEN_FILE), driverFiles: drivers, executeEnabled: process.env.SECURITY_WORKER_EXECUTION_ENABLED === 'true', inspectionFile: process.env.SECURITY_INSPECTION_REPORT_PATH, scanCatalog, scanningEnabled: process.env.SECURITY_WORKER_SCANNING_ENABLED === 'true' });
  server.listen(Number(process.env.SECURITY_WORKER_PORT || 8098), '127.0.0.1');
}
