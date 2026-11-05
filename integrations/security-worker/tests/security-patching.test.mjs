import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';import { promisify } from 'node:util';import { fileURLToPath } from 'node:url';
import { samplePlan, simulationDriver } from '../deploy/security-patching/simulation.mjs';
import { digest, validatePlan, newJob, issueApproval, checkApproval, applyJob, rollbackSubject, rollbackJob, patchView, discoverPlan } from '../server/incident-security/patching.js';
import { fileStore, readPatching } from '../server/incident-security/patch-store.js';
import { bundleDriver } from '../deploy/security-patching/bundle-driver.mjs';
const keys = generateKeyPairSync('ed25519');
function setup(options = {}) { const plan = samplePlan(), job = newJob(plan), driver = simulationDriver(plan, options), saved = []; const context = { driver, publicKey: keys.publicKey, save: async j => saved.push(structuredClone(j)) }; return { plan, job, driver, saved, context }; }
const approve = (subject, action = 'apply', extra = {}) => issueApproval(subject, { action, actor: 'local-operator', reason: '검토 완료', privateKey: keys.privateKey, ...extra });

test('plan validates pinned images, rollback artifact, policy baselines and unique targets', () => {
  for (const edit of [p => p.targets[0].desired = 'example:latest', p => p.targets[0].rollbackArtifact = p.targets[0].desired, p => delete p.policy.exam, p => p.targets.push(p.targets[0]), p => p.targets[0].checks = [], p => p.id = '../escape', p => p.expiresAt = p.createdAt]) {
    const p = samplePlan(); edit(p); assert.throws(() => validatePlan(p));
  }
});
test('signature rejects plan edits, wrong signing key, expired and wrong action approvals', () => {
  const p = samplePlan(), a = approve(p); checkApproval(p, a, 'apply', keys.publicKey);
  assert.throws(() => checkApproval({ ...p, id: 'patch-other' }, a, 'apply', keys.publicKey), /MISMATCH/);
  assert.throws(() => checkApproval(p, a, 'rollback', keys.publicKey), /MISMATCH/);
  assert.throws(() => checkApproval(p, a, 'apply', generateKeyPairSync('ed25519').publicKey), /SIGNATURE/);
  assert.throws(() => checkApproval(p, a, 'apply', keys.publicKey, Date.parse(a.expiresAt)), /EXPIRED/);
  assert.throws(() => checkApproval(p, { ...a, actor: 'other' }, 'apply', keys.publicKey), /SIGNATURE/);
});
test('no-op plan cannot execute even with valid approval', async () => { const p = samplePlan({ alreadyPatched: true }), j = newJob(p), d = simulationDriver(p); await assert.rejects(applyJob(j, approve(p), { driver: d, publicKey: keys.publicKey, save: async () => {} }), /NO_PATCH_REQUIRED/); assert.equal(d.calls.length, 0); });
test('all targets are preflighted and effects run strictly sequentially with durable intent', async () => {
  const s = setup(); await applyJob(s.job, approve(s.plan), s.context);
  assert.equal(s.job.status, 'completed');
  assert(s.driver.calls.indexOf('inspect:demo-app-2') < s.driver.calls.indexOf('apply:demo-app-1'));
  assert(s.driver.calls.indexOf('verify:demo-app-1') < s.driver.calls.indexOf('apply:demo-app-2'));
  assert(s.saved.some(j => j.results[0]?.status === 'applying' && j.results[0].backup));
  await assert.rejects(applyJob(s.job, approve(s.plan), s.context), /JOB_NOT_APPLICABLE/);
});
test('unapproved, wrong-mode or modified-recipe execution makes no changes', async () => {
  for (const variant of ['unapproved', 'mode', 'recipe']) { const s = setup(); if (variant === 'mode') s.driver.mode = 'operator'; if (variant === 'recipe') s.driver.recipeDigest = '0'.repeat(64); await assert.rejects(applyJob(s.job, variant === 'unapproved' ? null : approve(s.plan), s.context)); assert(!s.driver.calls.some(c => c.startsWith('apply:'))); }
});
test('policy, version, inventory or health drift on any target prevents all changes', async () => {
  for (const edit of [s => s.policy.exam = 'a'.repeat(64), s => s.artifact = 'different', s => s.inventoryDigest = 'b'.repeat(64), s => s.healthy = false]) { const s = setup(); edit(s.driver.states.get('demo-app-2')); await assert.rejects(applyJob(s.job, approve(s.plan), s.context), /DRIFT/); assert(!s.driver.calls.some(c => c.startsWith('apply:'))); }
});
test('backup failure stops without applying first or subsequent target', async () => {
  const s = setup({ failBackupTarget: 'demo-app-1' }); await assert.rejects(applyJob(s.job, approve(s.plan), s.context)); assert.equal(s.job.status, 'needs-review'); assert(!s.driver.calls.some(c => c.startsWith('apply:')));
});
test('approval expiry during backup prevents mutation', async () => {
  const s = setup(); let now = Date.now(); const a = approve(s.plan, 'apply', { now, ttlMs: 1000 }); const backup = s.driver.backup; s.driver.backup = async t => { const b = await backup(t); now += 2000; return b; };
  await assert.rejects(applyJob(s.job, a, { ...s.context, now: () => now }), /EXPIRED/); assert(!s.driver.calls.some(c => c.startsWith('apply:')));
});
test('postcheck failure stops subsequent target and rollback requires a separate state-bound approval', async () => {
  const s = setup({ failVerifyTarget: 'demo-app-1' }), a = approve(s.plan); await assert.rejects(applyJob(s.job, a, s.context), /POSTCHECK/);
  assert(!s.driver.calls.includes('apply:demo-app-2')); assert.equal(s.job.status, 'needs-review');
  await assert.rejects(rollbackJob(s.job, a, s.context), /MISMATCH/);
  await rollbackJob(s.job, approve(rollbackSubject(s.job), 'rollback'), s.context); assert.equal(s.job.status, 'rolled-back'); assert.equal(s.driver.states.get('demo-app-1').artifact, s.plan.targets[0].current);
});
test('full rollback is reverse order and replay is rejected', async () => {
  const s = setup(); await applyJob(s.job, approve(s.plan), s.context); const a = approve(rollbackSubject(s.job), 'rollback'); await rollbackJob(s.job, a, s.context);
  assert.deepEqual(s.driver.calls.filter(c => c.startsWith('rollback:')), ['rollback:demo-app-2', 'rollback:demo-app-1']); await assert.rejects(rollbackJob(s.job, a, s.context));
});
test('backup change rejects rollback and keeps later targets untouched', async () => {
  const s = setup(); await applyJob(s.job, approve(s.plan), s.context); s.job.results[1].backup.digest = 'c'.repeat(64);
  await assert.rejects(rollbackJob(s.job, approve(rollbackSubject(s.job), 'rollback'), s.context), /BACKUP_CHANGED/); assert.equal(s.job.status, 'rollback-failed'); assert(!s.driver.calls.some(c => c.startsWith('rollback:')));
});
test('rollback approval cannot be reused after state changes', async () => {
  const s = setup(); await applyJob(s.job, approve(s.plan), s.context); const a = approve(rollbackSubject(s.job), 'rollback'); s.job.events.push({ type: 'review', at: new Date().toISOString() }); await assert.rejects(rollbackJob(s.job, a, s.context), /MISMATCH/);
});
test('read-only view omits backup handles, credentials and signatures', () => {
  const s = setup(); s.job.approval = approve(s.plan); const v = patchView(s.job); assert.equal(v.executionEnabled, false); assert(!JSON.stringify(v).includes('signature')); assert(!JSON.stringify(v).includes('rollbackArtifact')); assert.equal(patchView(null).available, false);
});
test('durable store prevents duplicate jobs and concurrent workers; handles missing/corrupt data', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'patch-store-')); t.after(() => rm(dir, { recursive: true, force: true })); const store = fileStore(dir), s = setup();
  await store.write(s.job.id, s.job, true); await assert.rejects(store.write(s.job.id, s.job, true)); assert.deepEqual(await store.read(s.job.id), s.job);
  await store.locked(async () => { await assert.rejects(store.locked(async () => {}), /EEXIST/); });
  await assert.rejects(store.read('../other')); assert.equal((await readPatching(path.join(dir, 'missing.json'))).available, false);
  await writeFile(path.join(dir, 'corrupt.json'), '{'); await assert.rejects(readPatching(path.join(dir, 'corrupt.json')), /unavailable/);
});
test('approved recipe driver executes only pinned local hooks and rejects changed hooks or disallowed targets', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'patch-hook-')); t.after(() => rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'hook.mjs'), source = "let b='';for await(const c of process.stdin)b+=c;const v=JSON.parse(b);console.log(JSON.stringify({phase:v.phase,id:v.target.id}));";
  const hash = b => createHash('sha256').update(b).digest('hex'); await writeFile(file, source);
  const config = { schemaVersion: 1, mode: 'operator', kind: 'container-image', allowedTargets: ['demo-app-1'], executable: process.execPath, executableSha256: hash(await readFile(process.execPath)), hooks: Object.fromEntries(['inspect', 'backup', 'apply', 'verify', 'checkBackup', 'rollback'].map(p => [p, { file: 'hook.mjs', sha256: hash(source) }])) };
  const d = await bundleDriver(config, dir), target = samplePlan().targets[0]; assert.deepEqual(await d.inspect(target), { phase: 'inspect', id: target.id });
  await assert.rejects(d.inspect({ ...target, id: 'unapproved' }), /NOT_ALLOWED/);
  await writeFile(file, source + '\n'); await assert.rejects(d.apply(target), /HOOK_CHANGED/);
});
test('inventory discovery collects actual current artifacts and binds the reviewed policy and recipe', async () => {
  const s=setup(),catalog={id:'patch-inventory',policy:s.plan.policy,targets:s.plan.targets.map(({current,rollbackArtifact,inventoryDigest,...t})=>t)};
  const plan=await discoverPlan(catalog,{driver:s.driver});assert.equal(plan.recipeDigest,s.driver.recipeDigest);assert.equal(plan.targets[0].current,s.plan.targets[0].current);assert.equal(plan.targets[0].inventoryDigest,s.plan.targets[0].inventoryDigest);
  assert(!s.driver.calls.some(c=>c.startsWith('apply:')));s.driver.states.get('demo-app-1').quiescent=false;await assert.rejects(discoverPlan(catalog,{driver:s.driver}),/DRIFT/);
});
test('RPM plans require exact package/rollback identifiers and retain separate restart impacts',()=>{
  const p=samplePlan();p.targets=p.targets.slice(0,1);Object.assign(p.targets[0],{kind:'rpm',current:'nodejs-1:22.23.3-1.el9.x86_64',desired:'nodejs-1:22.23.4-1.el9.x86_64',rollbackArtifact:'nodejs-1:22.23.3-1.el9.x86_64'});assert.equal(validatePlan(p).targets[0].kind,'rpm');p.targets[0].desired='nodejs;shutdown';assert.throws(()=>validatePlan(p),/PINNED_PACKAGE/);
});
test('expired plan and post-backup drift never reach apply',async()=>{
  const old=samplePlan({now:Date.now()-7200000});assert.throws(()=>newJob(old),/EXPIRED/);
  const s=setup(),backup=s.driver.backup;s.driver.backup=async t=>{const b=await backup(t);s.driver.states.get(t.id).policy.lab='e'.repeat(64);return b;};await assert.rejects(applyJob(s.job,approve(s.plan),s.context),/DRIFT/);assert(!s.driver.calls.some(c=>c.startsWith('apply:')));
});
test('interrupted apply is never resumed blindly; recovery is separately approved rollback',async()=>{
  const s=setup(),apply=s.driver.apply;s.driver.apply=async(t,b)=>{await apply(t,b);throw Error('UNCERTAIN_EXIT');};await assert.rejects(applyJob(s.job,approve(s.plan),s.context));
  assert.equal(s.job.results[0].status,'applying');await assert.rejects(applyJob(s.job,approve(s.plan),s.context),/JOB_NOT_APPLICABLE/);
  await rollbackJob(s.job,approve(rollbackSubject(s.job),'rollback'),s.context);assert.equal(s.job.status,'rolled-back');
});
test('failed rollback can be retried only after another approval bound to latest state',async()=>{
  const s=setup({failRollbackTarget:'demo-app-2'});await applyJob(s.job,approve(s.plan),s.context);const a=approve(rollbackSubject(s.job),'rollback');await assert.rejects(rollbackJob(s.job,a,s.context));assert.equal(s.job.status,'rollback-failed');await assert.rejects(rollbackJob(s.job,a,s.context),/MISMATCH/);
  s.driver.rollback=async t=>{s.driver.states.get(t.id).artifact=t.current;};await rollbackJob(s.job,approve(rollbackSubject(s.job),'rollback'),s.context);assert.equal(s.job.status,'rolled-back');
});
test('backup failure can be reconciled by separately approved verification of original state without rollback effects',async()=>{
  const s=setup({failBackupTarget:'demo-app-1'});await assert.rejects(applyJob(s.job,approve(s.plan),s.context));await rollbackJob(s.job,approve(rollbackSubject(s.job),'rollback'),s.context);assert.equal(s.job.status,'rolled-back');assert(!s.driver.calls.some(c=>c.startsWith('rollback:')));
});
test('rollback approval expiring during backup validation prevents restoration commands',async()=>{
  const s=setup();await applyJob(s.job,approve(s.plan),s.context);let now=Date.now();const a=approve(rollbackSubject(s.job),'rollback',{now,ttlMs:1000}),check=s.driver.checkBackup;s.driver.checkBackup=async(t,b)=>{const ok=await check(t,b);now+=2000;return ok;};await assert.rejects(rollbackJob(s.job,a,{...s.context,now:()=>now}),/EXPIRED/);assert(!s.driver.calls.some(c=>c.startsWith('rollback:')));
});
test('operator CLI creates private keys, saves a reviewed plan and records signed approval without applying',async t=>{
  const root=await mkdtemp(path.join(tmpdir(),'patch-cli-'));t.after(()=>rm(root,{recursive:true,force:true}));const cli=fileURLToPath(new URL('../deploy/security-patching/cli.mjs',import.meta.url)),run=(...a)=>promisify(execFile)(process.execPath,[cli,...a]);
  const s=setup(),input=path.join(root,'plan-input.json');await writeFile(input,JSON.stringify(s.plan));await run('init',root);await run('plan',root,input);await run('approve',root,s.job.id,'operator','reviewed');
  const job=await fileStore(path.join(root,'jobs')).read(s.job.id),receipt=await fileStore(path.join(root,'jobs')).read(s.job.id+'.approval');assert.equal(job.status,'approved');assert.equal(job.results.length,0);assert.equal(patchView(job).approval.actor,'operator');checkApproval(s.plan,receipt,'apply',await readFile(path.join(root,'approval-public.pem'),'utf8'));
  const out=await run('show',root,s.job.id);assert.equal(JSON.parse(out.stdout).executionEnabled,false);assert(!out.stdout.includes('signature'));
  await assert.rejects(run('apply',root,s.job.id,'no-driver.json'),e=>e.stderr.includes('EXPLICIT_EXECUTION_REQUIRED'));
});
