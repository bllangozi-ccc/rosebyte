// node test_sign_v2_vectors.mjs : the browser implementation against every ChloHen-PQ Sign v2 vector. Apache-2.0
// Each case must give exactly the recorded results (same ok/error code, same signers), as the Python reference does.
import fs from 'fs'; import path from 'path'; import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url)), V = path.join(here, '..', 'test-vectors', 'chlohen-pq');
for (const f of ['vendor/xwing.noble.js', 'vendor/mldsa65.noble.js', 'chlohenpq.js', 'chlohensign.js']) await import(path.join(here, f));
const S = globalThis.ChloHenSign;
const doc = JSON.parse(fs.readFileSync(path.join(V, 'chlohen-pq-sign-v2.json')));
const fixtures = {};
const chainFor = (c) => {
  if (!c) return undefined;
  fixtures[c.fixture] ??= JSON.parse(fs.readFileSync(path.join(V, 'chain', c.fixture)));
  return S.fixtureChain(fixtures[c.fixture], c.tip);
};
let pass = 0, fail = 0;
for (const c of doc.cases) {
  const i = c.inputs, ledger = new S.Ledger(), got = [];
  for (let n = 0; n < (i.repeat || 1); n++) {
    try {
      if (i.kind === 'bundle') {
        const r = await S.verifyBundle(i.bundle_text, i.policy_text, { sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain), ledger, allowV1: !!i.allow_v1, maxLifetime: i.max_lifetime });
        got.push({ ok: true, signed_by: r.signed_by });
      } else {
        await S.verify(i.signature_text, { trusted: i.trusted, sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain) });
        got.push({ ok: true });
      }
    } catch (e) {
      if (!(e instanceof S.SignError)) { got.push({ ok: false, code: 'CRASH: ' + e.message }); continue; }
      got.push({ ok: false, code: e.code });
    }
  }
  const same = JSON.stringify(got) === JSON.stringify(c.expected);
  same ? pass++ : fail++;
  console.log((same ? 'PASS  ' : 'FAIL  ') + c.name.padEnd(32) + (same ? (c.expected.map((r) => r.ok ? 'ok' : r.code).join(', ')) : 'got ' + JSON.stringify(got) + ' want ' + JSON.stringify(c.expected)));
}
console.log(`\n${pass} of ${pass + fail} v2 vectors agree with the Python reference`);
process.exit(fail ? 1 : 0);
