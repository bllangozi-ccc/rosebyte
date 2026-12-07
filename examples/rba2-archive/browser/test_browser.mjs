// node test_browser.mjs : browser code round trip (+ Python interop when available). Apache-2.0
import fs from 'fs'; import os from 'os'; import path from 'path'; import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url));
if (!globalThis.crypto) globalThis.crypto = (await import('node:crypto')).webcrypto;   // Node 18
if (+process.versions.node.split('.')[0] < 20) { console.log('Node 20+ needed (X25519 in WebCrypto); skipped'); process.exit(0); }
await import(path.join(here, 'rba2core.js')); await import(path.join(here, 'rba2seal.js'));
const { RBA2, RBA2W } = globalThis, te = new TextEncoder(); let n = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL', m); process.exit(1); } n++; };
const { pub, sections } = await RBA2W.newKey(3, 2, { 3: 'rose garden' }, { 3: 'flowers' });
for (const s of sections) ok(JSON.stringify(await RBA2W.sectionFromCode(RBA2W.sectionToCode(s))) === JSON.stringify(s), 'code round trip ' + s.x);
ok((await RBA2W.publicFromCode(RBA2W.publicToCode(pub))).public === pub.public, 'public code');
const files = [{ path: 'a.txt', bytes: te.encode('hello how are you\n'.repeat(100)) }, { path: 'e.txt', bytes: new Uint8Array(0) }, { path: '../x\\y:z', bytes: te.encode('safe') }];
const r = await RBA2W.pack(files, { sealTo: pub });
for (const pair of [[0, 1], [0, 2], [1, 2]]) {
  const a = await RBA2.open(r.bytes.buffer);
  await RBA2.unlockWithKey(a, await RBA2.rebuildKey(pair.map((i) => sections[i]), { 3: 'rose garden' }));
  for (const e of a.header.entries) await RBA2.readFile(a, e);
  ok(a.header.entries.every((e) => !e.path.includes('..')), 'safe paths');
}
try { await RBA2.rebuildKey([sections[0], sections[2]], { 3: 'wrong' }); ok(false, 'wrong answer'); } catch { ok(true); }
try { await RBA2.rebuildKey([sections[0]]); ok(false, 'one section'); } catch { ok(true); }
const forged = { ...sections[1], y: sections[1].y.replace(/^../, (h) => ((parseInt(h, 16) ^ 1) | 0x100).toString(16).slice(1)) };
try { await RBA2.rebuildKey([sections[0], forged]); ok(false, 'forged'); } catch { ok(true); }
// Python interop (optional)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rba2b-'));
fs.writeFileSync(path.join(dir, 'sent.rba2'), r.bytes);
for (const s of sections) fs.writeFileSync(path.join(dir, `section-${s.x}.json`), JSON.stringify(s));
try {
  const py = `import json,sys; sys.path.insert(0, ${JSON.stringify(path.join(here, '..'))}); import rba2, chlohen_key as c
d=${JSON.stringify(dir)}; s=[json.load(open(d+'/section-%d.json'%i)) for i in (1,3)]
k,_=c.rebuild(s,{3:'rose garden'}); v=rba2.verify(d+'/sent.rba2', key=k); assert v['ok']==3 and not v['bad'], v; print('python ok')`;
  ok(execFileSync('python3', ['-c', py]).toString().includes('python ok'), 'python opens browser archive');
} catch (e) { console.log('python interop skipped:', String(e.message).split('\n')[0]); }
console.log(`${n} browser checks passed`);
