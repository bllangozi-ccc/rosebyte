// Backup kit signing, end to end: seal 2-of-3, sign, check, open; the same signature checked by the Python rba2 tool. Apache-2.0
import fs from 'fs'; import os from 'os'; import path from 'path'; import { execFileSync } from 'child_process'; import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url));
for (const f of ['vendor/xwing.noble.js', 'rba2core.js', 'rba2seal.js', 'chlohenpq.js', 'vendor/mldsa65.noble.js', 'chlohensign.js']) await import(path.join(here, f));
const { ChloHenPQ, ChloHenSign: S, RBA2, RBA2W } = globalThis, te = new TextEncoder(), td = new TextDecoder();
let n = 0; const ok = (c, m) => { if (!c) { console.log('FAIL', m); process.exit(1); } n++; console.log('PASS ', m); };
const { pub, sections } = await ChloHenPQ.newKey(3, 2, { 1: 'Owner', 2: 'Office', 3: 'Safe' });
const sk = await S.newSignKey(2, 1, { 1: 'This computer', 2: 'Spare (safe)' });
ok(sk.pub.need === 1 && sk.sections.length === 2, 'signing key: working copy + spare, either alone signs');
const seed = await S.rebuildSeed(sk.pub, [sk.sections[1]]);
const r = await RBA2W.pack([{ path: 'accounts/2026.csv', bytes: te.encode('date,amount\n2026-12-10,1250\n') }, { path: 'notes.txt', bytes: te.encode('hello') }], { sealTo: pub });
const sig = await S.sign(seed, await S.statement({ content: r.bytes, label: 'backup-2026-12-10.rba2', purpose: 'backup' }));
ok((await S.verify(sig, { trusted: sk.pub, content: r.bytes })).purpose === 'backup', 'signed backup verifies against the signing key');
const a = await RBA2.open(r.bytes.slice().buffer); await RBA2.unlockWithKey(a, await ChloHenPQ.rebuild(pub, [sections[0], sections[2]]));
ok(td.decode(await RBA2.readFile(a, a.header.entries.find((e) => e.path === 'notes.txt'))) === 'hello', 'signed backup opens with 2 of 3 sections');
const bad = r.bytes.slice(); bad[bad.length - 40] ^= 1;
try { await S.verify(sig, { trusted: sk.pub, content: bad }); ok(false, 'x'); } catch (e) { ok(/DIFFERENT content/.test(e.message), 'an altered backup is refused'); }
try { await S.verify(sig, { trusted: (await S.newSignKey(2, 1)).pub, content: r.bytes }); ok(false, 'x'); } catch (e) { ok(/not the key you trust/.test(e.message), 'a backup signed by someone else is refused'); }
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bks-'));
try {
  fs.writeFileSync(path.join(dir, 'b.rba2'), r.bytes); fs.writeFileSync(path.join(dir, 'b.rba2.sig'), JSON.stringify(sig)); fs.writeFileSync(path.join(dir, 'sp.json'), JSON.stringify(sk.pub));
  const out = execFileSync('python3', [path.join(here, '..', 'rba2.py'), 'checksig', path.join(dir, 'b.rba2'), path.join(dir, 'b.rba2.sig'), '--signer', path.join(dir, 'sp.json')], { encoding: 'utf8' });
  ok(/"valid": true/.test(out), 'the Python rba2 tool accepts the browser-signed backup');
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
console.log(`\n${n} of ${n} backup-signing checks pass`);
