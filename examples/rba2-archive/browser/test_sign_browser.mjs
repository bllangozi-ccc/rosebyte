// node test_sign_browser.mjs : ChloHen-PQ Sign browser code, checked against NIST vectors and the Python reference both ways. Apache-2.0
import fs from 'fs'; import os from 'os'; import path from 'path'; import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url'; import { randomBytes } from 'crypto';
const here = path.dirname(fileURLToPath(import.meta.url)), lib = path.join(here, '..');
if (+process.versions.node.split('.')[0] < 20) { console.log('Node 20+ needed'); process.exit(0); }
for (const f of ['vendor/xwing.noble.js', 'vendor/mldsa65.noble.js', 'chlohenpq.js', 'chlohensign.js']) await import(path.join(here, f));
const { ChloHenSign: S, MLDSA65 } = globalThis, te = new TextEncoder(); let n = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL', m); process.exit(1); } n++; console.log('PASS ', m); };
const refuses = async (f, re, m) => { try { await f(); ok(false, m); } catch (e) { ok(re.test(e.message), m + (re.test(e.message) ? '' : ' [' + e.message + ']')); } };
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex')), hex = (u) => Buffer.from(u).toString('hex');
const V = path.join(lib, 'test-vectors', 'chlohen-pq');
const py = (code, ...args) => execFileSync('python3', ['-c', 'import sys, os; sys.path.insert(0, ' + JSON.stringify(lib) + ')\n' + code, ...args], { encoding: 'utf8' }).trim();

// 1. NIST ACVP ML-DSA-65
const nist = JSON.parse(fs.readFileSync(path.join(V, 'nist-acvp-ml-dsa-65.json')));
ok(nist['keyGen_ML-DSA-65'].every((t) => hex(MLDSA65.keygen(unhex(t.seed)).publicKey).toUpperCase() === t.pk.toUpperCase()), 'NIST keyGen: all 25 seeds give the official public key');
const pure = nist['sigVer_ML-DSA-65_external_pure'];
ok(pure.every((t) => { let g; try { g = MLDSA65.verify(unhex(t.signature), unhex(t.message), unhex(t.pk), unhex(t.context)); } catch { g = false; } return g === t.testPassed; }),
   `NIST sigVer: all ${pure.length} ML-DSA-65 accept/reject results match`);

// 2. the Python-made vector, checked here
const v = JSON.parse(fs.readFileSync(path.join(V, 'chlohen-pq-sign-v1.json'))), content = unhex(v.content_hex);
for (const k of v.keys) for (const c of [[0, 1], [0, 2], [1, 2]])
  ok(hex(await S.rebuildSeed(k.public, c.map((i) => k.sections[i]))) === k.seed, `vector: ${k.public.sections ?? ''}key ${k.public.key.slice(0, 8)} rebuilds from sections ${c.map((i) => i + 1)}`);
for (const [i, s] of v.signatures.entries())
  ok(JSON.stringify(await S.verify(s, { trusted: v.keys[i].public, content })) === JSON.stringify(v.statement), `vector: Python signature ${i + 1} verifies here`);
ok((await S.verifyBundle(v.bundle, v.policy, { content, allowV1: true })).signed_by.length === 2, 'vector: Python 2-of-3 v1 bundle verifies here when v1 is allowed');
await refuses(() => S.verifyBundle(v.bundle, v.policy, { content }), /Legacy v1/, 'vector: the v1 bundle is refused unless v1 is allowed');
ok((await S.newPolicy(v.policy.name, 2, v.keys.map((k) => k.public))).id === v.policy.id, 'vector: policy id is the same here as in Python');
ok(JSON.stringify(await S.statement({ content, label: 'treasury-transfer-0001', purpose: 'approve', time: 1765324800, v: 1 })) === JSON.stringify(v.statement), 'vector: statement is the same here');

// 3. refusals
const s0 = v.signatures[0], k0 = v.keys[0].public, k1 = v.keys[1].public, mut = (f) => { const c = structuredClone(s0); f(c); return c; };
await refuses(() => S.verify(s0, { trusted: k0, content: te.encode('x') }), /DIFFERENT content/, 'different content refused');
await refuses(() => S.verify(mut((c) => { c.statement.label = 'treasury-transfer-0002'; }), { trusted: k0 }), /INVALID/, 'changed label refused');
await refuses(() => S.verify(mut((c) => { c.statement.time++; }), { trusted: k0 }), /INVALID/, 'changed time refused');
await refuses(() => S.verify(mut((c) => { c.sig = c.sig.slice(0, 200) + (c.sig[200] === '0' ? '1' : '0') + c.sig.slice(201); }), { trusted: k0 }), /INVALID/, 'flipped signature bit refused');
await refuses(() => S.verify(s0, { trusted: k1 }), /not the key you trust/, 'wrong trusted key refused');
await refuses(() => S.verify(mut((c) => { c.public = k1.public; }), { trusted: k0 }), /does not match/, 'swapped public key refused');
await refuses(() => S.verify(mut((c) => { c.suite = 'bonsai'; })), /unsupported/i, 'unknown suite refused');
await refuses(async () => S.verifyBundle(await S.bundle(v.policy, [s0, s0], true), v.policy, { content, allowV1: true }), /Only 1 of the 2/, 'same signer twice counts once');
await refuses(() => S.verifyBundle({ ...v.bundle }, { ...v.policy, need: 1 }, { content, allowV1: true }), /altered/, 'altered policy refused');
const forged = { ...v.keys[0].sections[1], y: v.keys[0].sections[1].y.replace(/^./, (c) => c === '0' ? '1' : '0') };
await refuses(() => S.rebuildSeed(k0, [v.keys[0].sections[0], forged]), /Section 2 is forged/, 'forged section refused and named');

// 4. made here, checked in Python (keys, sections, signatures, policy, bundle, unicode label)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chsign-'));
try {
  const keys = []; for (let i = 0; i < 3; i++) keys.push(await S.newSignKey(3, 2, { 1: 'Holder ' + i }));
  const doc = randomBytes(5000), seeds = [];
  for (const k of keys) seeds.push(await S.rebuildSeed(k.pub, [k.sections[0], k.sections[2]]));
  const tn = JSON.parse(fs.readFileSync(path.join(lib, 'test-vectors', 'chlohen-pq', 'chain', 'zcash-testnet.json')));
  const pol = await S.newPolicy('Release team', 2, keys.map((k) => k.pub));
  const st = await S.statement({ content: doc, label: 'Release £1.0 — café ✓ 🚀', purpose: 'release', policy: pol, network: tn.network_id,
                                 validFor: '1h', anchor: { height: 280000, hash: tn.blocks['280000'].hash, window: 10 } });
  const sigs = []; for (const s of seeds) sigs.push(await S.sign(s, st));
  const b = await S.bundle(pol, [sigs[0], sigs[1]]);
  ok((await S.verifyBundle(b, pol, { content: doc, network: tn.network_id, chain: S.fixtureChain(tn, 280001) })).signed_by.length === 2, 'browser-made v2 approval (real anchor) verifies here');
  fs.writeFileSync(path.join(dir, 'doc'), doc);
  fs.writeFileSync(path.join(dir, 'w.json'), JSON.stringify({ keys, sigs, pol, b }));
  const out = py(`
import json, chlohen_sign as S
w = json.load(open(sys.argv[1])); doc = open(sys.argv[2], 'rb').read(); r = []
net = 'zcash:05a60a92d99d85997cce3b87616c089f'
chain = S.FixtureChain(os.path.join(sys.argv[3], 'test-vectors', 'chlohen-pq', 'chain', 'zcash-testnet.json'), 280001)
for k in w['keys']:
    r.append(S.keypair(S.rebuild_seed(k['pub'], k['sections'][1:]))[1].hex() == k['pub']['public'])
for s, k in zip(w['sigs'], w['keys']):
    r.append(S.verify(s, trusted=k['pub'], content=doc, network=net, chain=chain)['label'] == 'Release \\u00a31.0 \\u2014 caf\\u00e9 \\u2713 \\U0001f680')
r.append(S.new_policy('Release team', 2, [k['pub'] for k in w['keys']])['id'] == w['pol']['id'])
r.append(len(S.verify_bundle(w['b'], w['pol'], doc, network=net, chain=chain, ledger=S.Ledger())['signed_by']) == 2)
try:
    S.verify(w['sigs'][0], trusted=w['keys'][0]['pub'], content=doc + b'x'); r.append(False)
except S.SignError:
    r.append(True)
print(json.dumps(r))`, path.join(dir, 'w.json'), path.join(dir, 'doc'), lib);
  const r = JSON.parse(out);
  ok(r.slice(0, 3).every(Boolean), 'browser-made keys: Python rebuilds all 3 from other sections');
  ok(r.slice(3, 6).every(Boolean), 'browser-made signatures (unicode label): Python verifies all 3');
  ok(r[6], 'browser-made policy id matches Python');
  ok(r[7], 'browser-made v2 2-of-3 approval (policy, network, expiry, real anchor) verifies in Python');
  ok(r[8], 'Python refuses a browser signature on different content');
  // and Python-made fresh signatures verified here
  const fresh = JSON.parse(py(`
import json, chlohen_sign as S
pub, secs = S.new_sign_key(2, 1)
st = S.statement(b'hello from python', label='\\u00e9t\\u00e9 \\U0001f680 \\u2028 "q" \\\\ /', purpose='p')
print(json.dumps({'pub': pub, 'sig': S.sign(S.rebuild_seed(pub, secs[:1]), st)}))`));
  ok((await S.verify(fresh.sig, { trusted: fresh.pub, content: te.encode('hello from python') })).label === 'été 🚀   "q" \\ /', 'fresh Python signature with awkward label verifies here');
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
console.log(`\n${n} of ${n} browser checks pass`);
