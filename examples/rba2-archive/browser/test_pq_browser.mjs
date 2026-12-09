// node test_pq_browser.mjs : ChloHen-PQ browser code, checked against the Python reference both ways. Apache-2.0
import fs from 'fs'; import os from 'os'; import path from 'path'; import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url)), lib = path.join(here, '..');
if (+process.versions.node.split('.')[0] < 20) { console.log('Node 20+ needed'); process.exit(0); }
for (const f of ['vendor/xwing.noble.js', 'rba2core.js', 'rba2seal.js', 'chlohenpq.js']) await import(path.join(here, f));
const { ChloHenPQ: PQ, RBA2, RBA2W } = globalThis, te = new TextEncoder(), td = new TextDecoder(); let n = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL', m); process.exit(1); } n++; console.log('PASS ', m); };
const canon = (o) => JSON.stringify(Object.keys(o).sort().reduce((r, k) => (r[k] = o[k], r), {}));
const refuses = async (f, m) => { try { await f(); ok(false, m); } catch { ok(true, m); } };
const V = path.join(lib, 'test-vectors', 'chlohen-pq');

// 1. official X-Wing vectors
for (const [i, t] of JSON.parse(fs.readFileSync(path.join(V, 'xwing-draft-11.json'))).entries()) {
  ok(PQ.hex(PQ.publicOf(PQ.unhex(t.seed))) === t.pk, `X-Wing vector ${i + 1}: public key`);
  ok(PQ.hex(PQ.decaps(PQ.unhex(t.ct), PQ.unhex(t.seed))) === t.ss, `X-Wing vector ${i + 1}: shared secret`);
}
// 2. the Python-made ChloHen-PQ vector, opened here
const v = JSON.parse(fs.readFileSync(path.join(V, 'chlohen-pq-v1.json')));
for (const c of [[0, 1, 2], [0, 2, 4], [1, 3, 4], [2, 3, 4]])
  ok(PQ.hex((await PQ.rebuild(v.public, c.map((i) => v.sections[i]))).seed) === v.seed, 'vector rebuild ' + c.map((i) => i + 1).join(','));
await refuses(() => PQ.rebuild(v.public, v.sections.slice(0, 2)), 'vector: 2 sections refused');
const forged = { ...v.sections[1], y: v.sections[1].y.replace(/^./, (c) => c === '0' ? '1' : '0') };
try { await PQ.rebuild(v.public, [v.sections[0], forged, v.sections[2]]); ok(false, 'forged'); } catch (e) { ok(/Section 2 is forged/.test(e.message), 'forged share refused and named'); }
ok(canon(await PQ.openSection(PQ.unhex(v.holder_seed), v.sealed_section_2)) === canon(v.sections[1]), 'vector: Python-sealed section opens');
ok(td.decode(await PQ.open(PQ.unhex(v.seed), v.sealed_message.envelope)) === v.sealed_message.plaintext, 'vector: Python-sealed message opens');
// 3. made here, opened in Python
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chpq-'));
const { pub, sections } = await PQ.newKey(5, 3, { 1: 'Vault', 2: 'CFO' });
const holder = PQ.newHolderKey(), env = await PQ.sealSection(sections[0], holder.pk);
await refuses(() => PQ.openSection(PQ.newHolderKey().seed, env), 'sealed section refuses another holder');
const files = [{ path: 'plan.md', bytes: te.encode('# Recovery plan\n'.repeat(200)) }, { path: 'x.bin', bytes: crypto.getRandomValues(new Uint8Array(4000)) }];
const arc = await RBA2W.pack(files, { sealTo: pub });
const a = await RBA2.open(arc.bytes.buffer);
ok(a.header.spec === '2.4' && a.header.seal.kdf === 'xwing-hkdf-sha256', 'archive header spec 2.4');
await RBA2.unlockWithKey(a, await PQ.rebuild(pub, [sections[4], sections[1], sections[3]]));
ok(td.decode(await RBA2.readFile(a, a.header.entries.find((e) => e.path === 'plan.md'))) === td.decode(files[0].bytes), 'archive opens here with 3 sections');
await refuses(async () => { const b = await RBA2.open(arc.bytes.buffer); await RBA2.unlockWithKey(b, PQ.newHolderKey()); }, 'archive refuses another key');
fs.writeFileSync(path.join(dir, 'pub.json'), JSON.stringify(pub));
sections.forEach((s) => fs.writeFileSync(path.join(dir, `s${s.x}.json`), JSON.stringify(s)));
fs.writeFileSync(path.join(dir, 'env.json'), JSON.stringify(env)); fs.writeFileSync(path.join(dir, 'holder.hex'), PQ.hex(holder.seed));
fs.writeFileSync(path.join(dir, 'js.rba2'), arc.bytes);
const py = `
import json,sys; sys.path.insert(0, ${JSON.stringify(lib)}); import rba2, chlohen_key as c; d=${JSON.stringify(dir)}
pub=json.load(open(d+'/pub.json')); secs=[json.load(open(d+'/s%d.json'%x)) for x in (2,3,5)]
seed,pk=c.rebuild_pq(pub,secs)
assert c.open_section(bytes.fromhex(open(d+'/holder.hex').read()), json.load(open(d+'/env.json')))==json.load(open(d+'/s1.json'))
rba2.unpack(d+'/js.rba2', d+'/out', key=seed)
assert open(d+'/out/plan.md').read().startswith('# Recovery plan')
rba2.pack(d+'/out', d+'/py.rba2', seal_to=pk); open(d+'/seed.hex','w').write(seed.hex()); print('ok')`;
ok(execFileSync('python3', ['-I', '-c', py]).toString().trim() === 'ok', 'Python rebuilds the JS key, opens the JS-sealed section and archive');
const b = await RBA2.open(fs.readFileSync(path.join(dir, 'py.rba2')).buffer);
await RBA2.unlockWithKey(b, { seed: PQ.unhex(fs.readFileSync(path.join(dir, 'seed.hex'), 'utf8')) });
ok(b.header.entries.length === 2, 'JS opens the Python-sealed archive');
for (const e of b.header.entries) await RBA2.readFile(b, e);
fs.rmSync(dir, { recursive: true });
console.log(`\n${n} checks pass`);
