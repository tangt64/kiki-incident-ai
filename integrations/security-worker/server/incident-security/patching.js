import { createHash, randomUUID, sign, verify } from 'node:crypto';

const need = (value, code) => { if (!value) throw new Error(code); };
const id = value => typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(value);
const text = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 300 && !/[\x00-\x1f]/.test(value);
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const copy = value => JSON.parse(JSON.stringify(value));
function freeze(value) { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; }
function ordered(value) { return Array.isArray(value) ? value.map(ordered) : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(k => [k, ordered(value[k])])) : value; }
export const digest = value => createHash('sha256').update(JSON.stringify(ordered(value))).digest('hex');
export async function discoverPlan(catalog, { driver, now = Date.now() }) {
  need(Array.isArray(catalog.targets) && catalog.targets.length > 0 && catalog.targets.length <= 10000, 'INVALID_TARGETS');
  const targets = [];
  for (const candidate of catalog.targets) {
    need(id(candidate.id) && ['rpm', 'container-image'].includes(candidate.kind), 'INVALID_TARGET');
    const state = await driver.inspect(freeze(copy(candidate)));
    need(state?.resourceId === candidate.id && state.healthy === true && state.quiescent === true && digest(state.policy) === digest(catalog.policy), 'BASELINE_DRIFT');
    targets.push({ ...candidate, current: state.artifact, rollbackArtifact: state.artifact, inventoryDigest: state.inventoryDigest });
  }
  return validatePlan({ schemaVersion: 1, id: catalog.id, mode: driver.mode, recipeDigest: driver.recipeDigest, policy: catalog.policy, targets, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 3600000).toISOString() }, now);
}
export function validatePlan(input, now = Date.now(), allowExpired = false) {
  const p = copy(input);
  need(p.schemaVersion === 1 && /^patch-[a-zA-Z0-9-]{1,60}$/.test(p.id) && ['simulation', 'operator'].includes(p.mode), 'INVALID_PLAN');
  need(Number.isFinite(Date.parse(p.createdAt)) && Number.isFinite(Date.parse(p.expiresAt)) && Date.parse(p.createdAt) <= now + 30000 && Date.parse(p.expiresAt) > Date.parse(p.createdAt) && Date.parse(p.expiresAt) - Date.parse(p.createdAt) <= 86400000, 'INVALID_PLAN_TIME');
  if (!allowExpired) need(Date.parse(p.expiresAt) > now, 'PLAN_EXPIRED');
  need(sha(p.recipeDigest) && p.policy && ['lab', 'exam', 'security'].every(k => sha(p.policy[k])) && Object.keys(p.policy).length === 3, 'POLICY_BASELINE_REQUIRED');
  need(Array.isArray(p.targets) && p.targets.length > 0 && p.targets.length <= 10000 && new Set(p.targets.map(t => t.id)).size === p.targets.length, 'INVALID_TARGETS');
  for (const t of p.targets) {
    need(id(t.id) && ['rpm', 'container-image'].includes(t.kind) && text(t.label) && text(t.current) && text(t.desired) && text(t.restartImpact), 'INVALID_TARGET');
    need(sha(t.inventoryDigest) && text(t.rollbackArtifact) && Array.isArray(t.checks) && t.checks.length > 0 && t.checks.length <= 10 && t.checks.every(id), 'BACKUP_AND_CHECKS_REQUIRED');
    need(Array.isArray(t.cves) && t.cves.length > 0 && t.cves.length <= 30 && t.cves.every(c => /^CVE-\d{4}-\d{4,8}$/.test(c)), 'INVALID_CVE');
    if (t.kind === 'container-image') need([t.current, t.desired, t.rollbackArtifact].every(v => /^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[a-f0-9]{64}$/.test(v)), 'PINNED_IMAGE_REQUIRED');
    if (t.kind === 'rpm') need([t.current, t.desired, t.rollbackArtifact].every(v => /^[a-zA-Z0-9][a-zA-Z0-9._+:-]{0,250}$/.test(v)), 'PINNED_PACKAGE_REQUIRED');
    need(t.rollbackArtifact === t.current, 'ROLLBACK_ARTIFACT_MISMATCH');
  }
  return p;
}
export function issueApproval(subject, { action, actor, reason, privateKey, now = Date.now(), ttlMs = 900000 }) {
  need(['apply', 'rollback'].includes(action) && text(actor) && text(reason) && ttlMs > 0 && ttlMs <= 3600000, 'INVALID_APPROVAL');
  const body = { schemaVersion: 1, id: randomUUID(), action, subjectHash: digest(subject), actor, reason, issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + ttlMs).toISOString() };
  return { ...body, signature: sign(null, Buffer.from(JSON.stringify(ordered(body))), privateKey).toString('base64') };
}
export function checkApproval(subject, approval, action, publicKey, now = Date.now()) {
  const { signature, ...body } = approval || {};
  need(body.schemaVersion === 1 && body.action === action && body.subjectHash === digest(subject) && text(body.actor) && text(body.reason), 'APPROVAL_MISMATCH');
  need(Number.isFinite(Date.parse(body.issuedAt)) && Date.parse(body.issuedAt) <= now + 30000 && Date.parse(body.expiresAt) > now && Date.parse(body.expiresAt) - Date.parse(body.issuedAt) <= 3600000, 'APPROVAL_EXPIRED');
  need(typeof signature === 'string' && verify(null, Buffer.from(JSON.stringify(ordered(body))), publicKey, Buffer.from(signature, 'base64')), 'INVALID_SIGNATURE');
}
export function newJob(input, now = Date.now()) {
  const plan = validatePlan(input, now);
  return { schemaVersion: 1, id: plan.id, plan, planHash: digest(plan), status: 'awaiting-approval', results: [], events: [], createdAt: new Date(now).toISOString() };
}
function event(job, type, target, now) { job.events.push({ type, target: target || null, at: new Date(now()).toISOString() }); }
function assertBaseline(plan, target, state, expectedArtifact = target.current) {
  need(state && state.resourceId === target.id && state.artifact === expectedArtifact && state.healthy === true && state.quiescent === true && digest(state.policy) === digest(plan.policy), 'BASELINE_DRIFT');
  if (expectedArtifact === target.current) need(state.inventoryDigest === target.inventoryDigest, 'INVENTORY_DRIFT');
}
// Caller must hold the worker's global durable lock. Every intent is saved before effects.
export async function applyJob(job, approval, { driver, publicKey, save, now = Date.now }) {
  need(['awaiting-approval', 'approved'].includes(job.status) && job.planHash === digest(job.plan), 'JOB_NOT_APPLICABLE');
  if(job.status === 'approved') need(digest(job.approval) === digest(approval), 'APPROVAL_MISMATCH');
  const plan = freeze(validatePlan(job.plan, now()));
  checkApproval(plan, approval, 'apply', publicKey, now());
  need(driver.mode === plan.mode && driver.recipeDigest === plan.recipeDigest, 'DRIVER_MISMATCH');
  need(plan.targets.some(t => t.current !== t.desired), 'NO_PATCH_REQUIRED');
  // All target baselines are verified before the first mutation.
  for (const t of plan.targets) assertBaseline(plan, t, await driver.inspect(t));
  job.approval = copy(approval); job.status = 'applying'; event(job, 'approved', null, now); await save(job);
  try {
    for (const t of plan.targets) {
      checkApproval(plan, approval, 'apply', publicKey, now());
      validatePlan(plan, now());
      assertBaseline(plan, t, await driver.inspect(t));
      if (t.current === t.desired) { job.results.push({ target: t.id, status: 'already-patched' }); await save(job); continue; }
      const result = { target: t.id, status: 'preparing' }; job.results.push(result); await save(job);
      const backup = await driver.backup(t);
      need(backup && backup.artifact === t.rollbackArtifact && sha(backup.digest) && id(backup.id), 'BACKUP_NOT_VERIFIED');
      need(await driver.checkBackup(t, backup) === true, 'BACKUP_CHANGED');
      checkApproval(plan, approval, 'apply', publicKey, now()); validatePlan(plan, now());
      assertBaseline(plan, t, await driver.inspect(t));
      result.backup = copy(backup); result.status = 'applying'; event(job, 'apply-started', t.id, now); await save(job);
      await driver.apply(t, backup);
      assertBaseline(plan, t, await driver.inspect(t), t.desired);
      need(await driver.verify(t, t.desired, t.checks) === true, 'POSTCHECK_FAILED');
      result.status = 'verified'; event(job, 'verified', t.id, now); await save(job);
    }
    job.status = 'completed'; event(job, 'completed', null, now); await save(job);
  } catch (error) {
    job.status = 'needs-review'; event(job, 'stopped', job.results.at(-1)?.target, now); await save(job);
    throw error;
  }
  return job;
}
export function rollbackSubject(job) {
  need(['completed', 'needs-review', 'applying', 'rollback-failed', 'rolling-back'].includes(job.status), 'ROLLBACK_NOT_AVAILABLE');
  return { action: 'rollback', jobId: job.id, planHash: job.planHash, stateHash: digest(job), targets: job.results.filter(r => r.backup && ['applying', 'verified', 'rolling-back'].includes(r.status)).map(r => r.target).reverse() };
}
export async function rollbackJob(job, approval, { driver, publicKey, save, now = Date.now }) {
  need(job.planHash === digest(job.plan), 'PLAN_CHANGED');
  const plan = freeze(validatePlan(job.plan, now(), true)), subject = rollbackSubject(job);
  checkApproval(subject, approval, 'rollback', publicKey, now());
  need(driver.mode === plan.mode && driver.recipeDigest === plan.recipeDigest, 'DRIVER_MISMATCH');
  job.status = 'rolling-back'; job.rollbackApproval = copy(approval); event(job, 'rollback-approved', null, now); await save(job);
  try {
    if (!subject.targets.length) {
      // Backup may have failed before any mutation. Prove the original state instead of issuing rollback commands.
      for (const t of plan.targets) { checkApproval(subject, approval, 'rollback', publicKey, now()); assertBaseline(plan, t, await driver.inspect(t)); need(await driver.verify(t, t.current, t.checks) === true, 'ROLLBACK_CHECK_FAILED'); }
    }
    for (const id of subject.targets) {
      checkApproval(subject, approval, 'rollback', publicKey, now());
      const t = plan.targets.find(t => t.id === id), r = job.results.find(r => r.target === id);
      const current = await driver.inspect(t);
      need(current.resourceId === t.id && current.quiescent === true && [t.current, t.desired].includes(current.artifact) && digest(current.policy) === digest(plan.policy), 'ROLLBACK_BASELINE_DRIFT');
      need(await driver.checkBackup(t, r.backup) === true, 'BACKUP_CHANGED');
      checkApproval(subject, approval, 'rollback', publicKey, now());
      const checked = await driver.inspect(t);
      need(checked.resourceId === t.id && checked.quiescent === true && [t.current, t.desired].includes(checked.artifact) && digest(checked.policy) === digest(plan.policy), 'ROLLBACK_BASELINE_DRIFT');
      r.status = 'rolling-back'; await save(job);
      await driver.rollback(t, r.backup);
      assertBaseline(plan, t, await driver.inspect(t));
      need(await driver.verify(t, t.current, t.checks) === true, 'ROLLBACK_CHECK_FAILED');
      r.status = 'rolled-back'; event(job, 'rolled-back', id, now); await save(job);
    }
    job.status = 'rolled-back'; event(job, 'rollback-completed', null, now); await save(job);
  } catch (error) { job.status = 'rollback-failed'; event(job, 'rollback-stopped', null, now); await save(job); throw error; }
  return job;
}
export function patchView(job, now = Date.now()) {
  if (!job) return { schemaVersion: 1, available: false, executionEnabled: false };
  const p = validatePlan(job.plan, now, true);
  need(job.id === p.id && job.planHash === digest(p) && Array.isArray(job.results) && job.results.length <= p.targets.length && Array.isArray(job.events) && job.events.length <= 1000, 'INVALID_JOB');
  need(['awaiting-approval', 'approved', 'applying', 'completed', 'needs-review', 'rolling-back', 'rolled-back', 'rollback-failed'].includes(job.status), 'INVALID_JOB_STATUS');
  need(job.results.every(r => p.targets.some(t => t.id === r.target) && ['preparing', 'applying', 'verified', 'already-patched', 'rolling-back', 'rolled-back'].includes(r.status)), 'INVALID_RESULTS');
  need(job.events.every(e => text(e.type) && (!e.target || p.targets.some(t => t.id === e.target)) && Number.isFinite(Date.parse(e.at))), 'INVALID_EVENTS');
  if (job.approval) need(text(job.approval.actor) && text(job.approval.reason) && Number.isFinite(Date.parse(job.approval.expiresAt)), 'INVALID_APPROVAL');
  return { schemaVersion: 1, available: true, executionEnabled: false, id: p.id, mode: p.mode, status: job.status, planHash: job.planHash, expiresAt: p.expiresAt, expired: Date.parse(p.expiresAt) <= now,
    approval: job.approval && { actor: job.approval.actor, reason: job.approval.reason, expiresAt: job.approval.expiresAt },
    targets: p.targets.map(t => ({ id: t.id, label: t.label, kind: t.kind, current: t.current, desired: t.desired, restartImpact: t.restartImpact, cves: t.cves, checks: t.checks, needsPatch: t.current !== t.desired, status: job.results.find(r => r.target === t.id)?.status || 'pending' })),
    events: job.events.map(e => ({ type: e.type, target: e.target, at: e.at })) };
}
