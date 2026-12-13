// node conformance.mjs [--out browser.jsonl] : the browser implementation's conformance report (see README.md). Apache-2.0
import fs from 'fs'; import path from 'path'; import crypto from 'crypto'; import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url)), V = path.join(here, '..'), B = path.join(here, '..', '..', '..', 'browser');
for (const f of ['vendor/xwing.noble.js', 'vendor/mldsa65.noble.js', 'chlohenpq.js', 'chlohensign.js']) await import(path.join(B, f));
const S = globalThis.ChloHenSign;
const raw = fs.readFileSync(path.join(V, 'chlohen-pq-sign-v2.json')), doc = JSON.parse(raw), fixtures = {};
const chainFor = (c) => {
  if (!c) return undefined;
  fixtures[c.fixture] ??= JSON.parse(fs.readFileSync(path.join(V, 'chain', c.fixture)));
  return S.fixtureChain(fixtures[c.fixture], c.tip);
};
const lines = [JSON.stringify({ format: 'chlohen-pq-sign-v2-conformance-1', implementation: 'chlohensign.js (browser, run in Node)',
  version: 'v2 revision 2', vectors_sha256: crypto.createHash('sha256').update(raw).digest('hex'), cases: doc.cases.length })];
for (const c of doc.cases) {
  const i = c.inputs, ledger = new S.Ledger(), results = [];
  for (let n = 0; n < (i.repeat || 1); n++) {
    try {
      if (i.kind === 'bundle') {
        const r = await S.verifyBundle(i.bundle_text, i.policy_text, { sha256: i.expect_sha256, network: i.network, now: i.now,
          chain: chainFor(i.chain), ledger, allowV1: !!i.allow_v1, maxLifetime: i.max_lifetime });
        results.push({ ok: true, signed_by: r.signed_by });
      } else {
        await S.verify(i.signature_text, { trusted: i.trusted, sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain) });
        results.push({ ok: true });
      }
    } catch (e) {
      results.push({ ok: false, code: e instanceof S.SignError ? e.code : 'CRASH: ' + e.message });
    }
  }
  lines.push(JSON.stringify({ case: c.name, results }));
}
const out = process.argv.indexOf('--out') > 0 ? process.argv[process.argv.indexOf('--out') + 1] : null;
if (out) { fs.writeFileSync(out, lines.join('\n') + '\n'); console.log('wrote ' + out + ': ' + doc.cases.length + ' cases'); }
else process.stdout.write(lines.join('\n') + '\n');
