import { digest } from '../../server/incident-security/patching.js';
export const simulationRecipe = digest({ driver: 'memory-only', version: 1 });
export function samplePlan({ alreadyPatched = false, now = Date.now() } = {}) {
  const image = number => 'example.invalid/portal@sha256:' + String(number).repeat(64);
  const policy = Object.fromEntries(['lab', 'exam', 'security'].map(k => [k, digest({ unchanged: k })]));
  return { schemaVersion: 1, id: 'patch-local-demo', mode: 'simulation', recipeDigest: simulationRecipe, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 3600000).toISOString(), policy,
    targets: [1, 2].map(n => ({ id: 'demo-app-' + n, label: '모의 앱 ' + n, kind: 'container-image', current: image(alreadyPatched ? 2 : 1), desired: image(2), rollbackArtifact: image(alreadyPatched ? 2 : 1), restartImpact: '이 대상만 교체 · 콘솔 재연결 가능', inventoryDigest: digest({ inventory: n, initial: true }), cves: ['CVE-2026-111497'], checks: ['http-health', 'auth-boundary', 'policy-preserved'] })) };
}
export function simulationDriver(plan, { failVerifyTarget, failBackupTarget, failRollbackTarget } = {}) {
  const states = new Map(plan.targets.map(t => [t.id, { resourceId: t.id, artifact: t.current, inventoryDigest: t.inventoryDigest, policy: structuredClone(plan.policy), healthy: true, quiescent: true }]));
  const backups = new Map(), calls = [];
  return { mode: 'simulation', recipeDigest: simulationRecipe, states, calls,
    async inspect(t) { calls.push('inspect:' + t.id); return structuredClone(states.get(t.id)); },
    async backup(t) { calls.push('backup:' + t.id); if (t.id === failBackupTarget) throw Error('SIMULATED_BACKUP_FAILURE'); const b = { id: 'backup-' + t.id, artifact: t.current, digest: digest(states.get(t.id)) }; backups.set(t.id, structuredClone(b)); return b; },
    async checkBackup(t, b) { return digest(b) === digest(backups.get(t.id)); },
    async apply(t) { calls.push('apply:' + t.id); states.get(t.id).artifact = t.desired; },
    async verify(t, artifact) { calls.push('verify:' + t.id); return states.get(t.id).artifact === artifact && !(artifact === t.desired && artifact !== t.current && t.id === failVerifyTarget); },
    async rollback(t) { calls.push('rollback:' + t.id); if (t.id === failRollbackTarget) throw Error('SIMULATED_ROLLBACK_FAILURE'); states.get(t.id).artifact = t.current; },
  };
}
