import { readFile, lstat, realpath } from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { digest } from '../../server/incident-security/patching.js';
// Hooks are reviewed local operator files, never HTTP/user-supplied commands.
export async function bundleDriver(config, root) {
  const required = ['inspect', 'backup', 'apply', 'verify', 'checkBackup', 'rollback'];
  if (config.schemaVersion !== 1 || config.mode !== 'operator' || !['rpm', 'container-image'].includes(config.kind) || !path.isAbsolute(config.executable) || !Array.isArray(config.allowedTargets) || !config.allowedTargets.length) throw Error('INVALID_DRIVER_CONFIG');
  const base = await realpath(root), executable = await realpath(config.executable);
  const hash = b => createHash('sha256').update(b).digest('hex');
  if (hash(await readFile(executable)) !== config.executableSha256) throw Error('EXECUTABLE_CHANGED');
  const hooks = {};
  for (const phase of required) {
    const spec = config.hooks?.[phase];
    if (!spec || !/^[a-zA-Z0-9_.-]+\.(mjs|js|py)$/.test(spec.file)) throw Error('INVALID_HOOK');
    const file = path.join(base, spec.file), stat = await lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024 || hash(await readFile(file)) !== spec.sha256) throw Error('HOOK_CHANGED');
    hooks[phase] = { ...spec, file };
  }
  const driver = { mode: 'operator', recipeDigest: digest(config) };
  for (const phase of required) driver[phase] = async (target, ...args) => {
    if (target.kind !== config.kind || !config.allowedTargets.includes(target.id)) throw Error('TARGET_NOT_ALLOWED');
    for (const spec of Object.values(hooks)) if (hash(await readFile(spec.file)) !== spec.sha256) throw Error('HOOK_CHANGED');
    if (hash(await readFile(executable)) !== config.executableSha256) throw Error('EXECUTABLE_CHANGED');
    return new Promise((resolve, reject) => {
      const child = spawn(executable, [hooks[phase].file], { cwd: base, shell: false, windowsHide: true, env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, HOME: process.env.HOME }, stdio: ['pipe', 'pipe', 'pipe'] });
      let output = '', finished = false;
      const done = (error, value) => { if (finished) return; finished = true; clearTimeout(timer); error ? reject(error) : resolve(value); };
      const timer = setTimeout(() => { child.kill(); done(Error('HOOK_TIMEOUT')); }, Math.min(300000, Math.max(1000, config.timeoutMs || 60000)));
      child.on('error', () => done(Error('HOOK_START_FAILED')));
      child.stdin.on('error', () => {});
      child.stdout.on('data', b => { output += b.toString(); if (Buffer.byteLength(output) > 262144) { child.kill(); done(Error('HOOK_OUTPUT_LIMIT')); } });
      child.stderr.resume();
      child.on('close', code => { if (code !== 0) return done(Error('HOOK_FAILED')); try { const result=JSON.parse(output);if(phase==='inspect'&&(target.nodeId||target.workKeyDigest)&&(result.nodeId!==target.nodeId||result.workKeyDigest!==target.workKeyDigest))return done(Error('CONTROLLER_NODE_SCOPE_MISMATCH'));done(null,result); } catch { done(Error('INVALID_HOOK_RESULT')); } });
      child.stdin.end(JSON.stringify({ phase, target, arguments: args }));
    });
  };
  return driver;
}
