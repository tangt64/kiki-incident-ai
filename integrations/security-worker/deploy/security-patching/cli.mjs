import { readFile, writeFile, mkdir, lstat } from 'node:fs/promises';
import { generateKeyPairSync } from 'node:crypto';
import path from 'node:path';
import { fileStore, readPrivateJson } from '../../server/incident-security/patch-store.js';
import { newJob, issueApproval, applyJob, rollbackJob, rollbackSubject, patchView, discoverPlan, validatePlan } from '../../server/incident-security/patching.js';
import { bundleDriver } from './bundle-driver.mjs';

const [command, root, ...args] = process.argv.slice(2);
if (!root || !path.isAbsolute(root)) throw Error('Usage: cli.mjs init|plan|show|approve|apply|rollback-approve|rollback ROOT ...');
const store = fileStore(path.join(root, 'jobs'));
async function privatePath(file, directory = false) { const s=await lstat(file);if(s.isSymbolicLink() || (directory ? !s.isDirectory() : !s.isFile()) || (process.platform==='linux' && ((s.mode&0o077)!==0 || s.uid!==process.getuid())))throw Error('PRIVATE_WORKER_PATH_REQUIRED'); }
const publicKey = async () => { const p=path.join(root,'approval-public.pem');await privatePath(p);return readFile(p,'utf8'); };
const privateKey = async () => { const p=path.join(root,'approval-private.pem');await privatePath(p);return readFile(p,'utf8'); };
try {
  if(command!=='init')await privatePath(root,true);
  if (command === 'init') {
    await mkdir(root, { recursive: true, mode: 0o700 });
    await privatePath(root,true);
    const pair = generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    await writeFile(path.join(root, 'approval-private.pem'), pair.privateKey, { flag: 'wx', mode: 0o600 });
    await writeFile(path.join(root, 'approval-public.pem'), pair.publicKey, { flag: 'wx', mode: 0o600 });
    console.log(JSON.stringify({ initialized: true, applyEnabled: false }));
  } else if (command === 'inventory') {
    const [catalogFile, configFile] = args, catalog = await readPrivateJson(catalogFile), config = await readPrivateJson(configFile);
    const driver = await bundleDriver(config, path.dirname(path.resolve(configFile)));
    const plan = await discoverPlan(catalog, { driver });
    await store.locked(() => store.write(plan.id, newJob(plan), true)); console.log(JSON.stringify(patchView(newJob(plan))));
  } else if (command === 'plan') {
    const job = newJob(await readPrivateJson(args[0]));
    await store.locked(() => store.write(job.id, job, true)); console.log(JSON.stringify(patchView(job)));
  } else if (command === 'show') console.log(JSON.stringify(patchView(await store.read(args[0]))));
  else if (['approve', 'rollback-approve'].includes(command)) {
    const [jobId, actor, reason] = args;
    await store.locked(async () => {
      const job = await store.read(jobId), rollback = command === 'rollback-approve';
      patchView(job);if(!rollback)validatePlan(job.plan);
      if (!rollback && !['awaiting-approval','approved'].includes(job.status)) throw Error('JOB_NOT_APPLICABLE');
      if(rollback)job.events.push({type:'rollback-approval-issued',target:null,at:new Date().toISOString()});
      const approval = issueApproval(rollback ? rollbackSubject(job) : job.plan, { action: rollback ? 'rollback' : 'apply', actor, reason, privateKey: await privateKey() });
      await store.write(jobId + (rollback ? '.rollback-approval' : '.approval'), approval);
      if(!rollback){job.approval=approval;job.status='approved';job.events.push({type:'approval-issued',target:null,at:new Date().toISOString()});}
      await store.write(jobId,job);
      console.log(JSON.stringify({ approved: true, action: approval.action, planHash: job.planHash, expiresAt: approval.expiresAt, applied: false }));
    });
  } else if (['apply', 'rollback'].includes(command)) {
    const [jobId, configFile, confirmation] = args;
    if (confirmation !== '--execute-approved-operator-job') throw Error('EXPLICIT_EXECUTION_REQUIRED');
    if (process.platform !== 'linux') throw Error('OPERATOR_WORKER_REQUIRES_LINUX');
    await store.locked(async () => {
      let fence; try { fence = await store.read('worker-state'); } catch(e) { if (e.code !== 'ENOENT') throw e; }
      if (fence?.jobId && fence.jobId !== jobId) throw Error('PREVIOUS_JOB_REQUIRES_REVIEW');
      const job = await store.read(jobId), config = await readPrivateJson(configFile);
      const driver = await bundleDriver(config, path.dirname(path.resolve(configFile)));
      const approval = await store.read(jobId + (command === 'rollback' ? '.rollback-approval' : '.approval'));
      await (command === 'apply' ? applyJob : rollbackJob)(job, approval, { driver, publicKey: await publicKey(), save: async j => { await store.write('worker-state', { jobId, action: command }); await store.write(jobId, j); } });
      await store.write('worker-state', { jobId: null, completedJob: jobId, status: job.status });
      console.log(JSON.stringify(patchView(job)));
    });
  } else throw Error('UNKNOWN_COMMAND');
} catch (error) { console.error(JSON.stringify({ stopped: true, reason: /^[A-Z_]+$/.test(error.message) ? error.message : 'PATCH_WORKER_FAILED' })); process.exitCode = 1; }
