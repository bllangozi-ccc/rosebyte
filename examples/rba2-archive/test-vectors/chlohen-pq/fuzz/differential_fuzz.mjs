// node differential_fuzz.mjs fuzz-cases.jsonl : the browser verifier against every Python result. Apache-2.0
// Any difference (accepted vs refused, a different code, different signers) or any crash fails.
import fs from 'fs'; import path from 'path'; import readline from 'readline'; import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url)), B = path.join(here, '..', '..', '..', 'browser');
for (const f of ['vendor/xwing.noble.js', 'vendor/mldsa65.noble.js', 'chlohenpq.js', 'chlohensign.js']) await import(path.join(B, f));
const S = globalThis.ChloHenSign;
const fixtures = {};
const chainFor = (c) => {
  if (!c) return undefined;
  fixtures[c.fixture] ??= JSON.parse(fs.readFileSync(path.join(here, '..', 'chain', c.fixture)));
  return S.fixtureChain(fixtures[c.fixture], c.tip);
};
async function runJs(i) {
  const ledger = new S.Ledger(), out = [];
  for (let n = 0; n < (i.repeat || 1); n++) {
    try {
      if (i.kind === 'bundle') {
        const r = await S.verifyBundle(i.bundle_text, i.policy_text, { sha256: i.expect_sha256, network: i.network, now: i.now,
          chain: chainFor(i.chain), ledger, allowV1: !!i.allow_v1, maxLifetime: i.max_lifetime });
        out.push({ ok: true, signed_by: r.signed_by });
      } else {
        await S.verify(i.signature_text, { trusted: i.trusted, sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain) });
        out.push({ ok: true });
      }
    } catch (e) {
      out.push({ ok: false, code: e instanceof S.SignError ? e.code : 'CRASH:' + (e && e.name) + ':' + (e && e.message) });
    }
  }
  return out;
}
let n = 0, diff = 0;
const rl = readline.createInterface({ input: fs.createReadStream(process.argv[2]) });
for await (const line of rl) {
  if (!line) continue;
  const c = JSON.parse(line), got = await runJs(c.inputs);
  n++;
  if (JSON.stringify(got) !== JSON.stringify(c.python)) {
    diff++;
    if (diff <= 15) console.log('DIFFERENT case ' + c.n + ': python ' + JSON.stringify(c.python) + ' browser ' + JSON.stringify(got) + '\n  ' + JSON.stringify(c.inputs).slice(0, 400));
  }
}
console.log(`browser: ${n} cases, ${diff} disagreements with Python`);
process.exit(diff ? 1 : 0);
