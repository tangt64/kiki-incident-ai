import { mkdir, open, lstat, readFile, rename, unlink } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { patchView } from './patching.js';
const safe = name => /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,90}$/.test(name);
export async function readPrivateJson(file) {
  const before = await lstat(file); if (!before.isFile() || before.isSymbolicLink()) throw Error('INVALID_FILE');
  const h = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try { const s = await h.stat(); if (!s.isFile() || s.ino !== before.ino || s.dev !== before.dev || s.size > 2 * 1024 * 1024) throw Error('INVALID_FILE'); const b = Buffer.alloc(2 * 1024 * 1024 + 1); const r = await h.read(b, 0, b.length, 0); if (r.bytesRead > 2 * 1024 * 1024) throw Error('INVALID_FILE'); return JSON.parse(b.subarray(0, r.bytesRead).toString('utf8')); } finally { await h.close(); }
}
export function fileStore(root) {
  const file = name => { if (!safe(name)) throw Error('INVALID_ID'); return path.join(root, name + '.json'); };
  async function write(name, value, exclusive = false) {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const target = file(name), temp = target + '.new';
    const h = await open(temp, 'wx', 0o600);
    try { await h.writeFile(JSON.stringify(value)); await h.sync(); } finally { await h.close(); }
    try { if (exclusive) { const h = await open(target, 'wx', 0o600); await h.close(); } await rename(temp, target); } catch(e) { await unlink(temp); throw e; }
    if(process.platform==='linux'){const directory=await open(root,'r');try{await directory.sync();}finally{await directory.close();}}
  }
  return { read: async name => readPrivateJson(file(name)), write,
    async locked(fn) { await mkdir(root, { recursive: true, mode: 0o700 }); const p = path.join(root, 'worker.lock'); const h = await open(p, 'wx', 0o600); try { await h.writeFile(String(process.pid)); return await fn(); } finally { await h.close(); await unlink(p); } },
  };
}
export async function readPatching(file = process.env.SECURITY_PATCH_JOB_PATH || path.join(process.env.DATA_ROOT_DIR || 'data', 'security-patching', 'latest.json')) {
  try { return patchView(await readPrivateJson(file)); } catch(e) { if (e.code === 'ENOENT') return patchView(null); throw Error('Patch report unavailable'); }
}
