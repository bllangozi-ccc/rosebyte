#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation testing of the browser verifier (browser/chlohensign.js) against the v2 vectors, as mutation_test.py does
for Python. Each mutant runs in its own Node process on a temporary copy; the real files are never changed.
(Keeping integers above 2^53 - 1 exact as BigInt is not mutated: every such number is refused as out of range wherever it
appears, so rounding it could never change a result. The mutant would be equivalent.)

    python3 test-vectors/chlohen-pq/fuzz/mutation_test_js.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
B = ROOT / "browser"
SRC = (B / "chlohensign.js").read_text()

MUTANTS = [
    ("canon: DEL left raw (the v1 bug)", "/[\\u007f-\\uffff]/g", "/[\\u0080-\\uffff]/g"),
    ("parse: duplicate keys allowed", "if (seen.has(k)) flag(", "if (false) flag("),
    ("parse: fractions allowed", "flag('number ' + lex + ' is not a plain integer');", ""),
    ("parse: lone surrogates allowed", "          flag('a lone surrogate');\n", "\n"),
    ("parse: no depth limit", "&& depth > MAX_DEPTH)", "&& false)"),
    ("parse: raw control characters allowed", "if (c < ' ') bad(", "if (false) bad("),
    ("hex: upper case accepted", "/^[0-9a-f]*$/.test(s)", "/^[0-9a-fA-F]*$/.test(s)"),
    ("text: UTF-16 units", "const cps = (s) => [...s].length;", "const cps = (s) => s.length;"),
    ("statement: not_after before time allowed", "if (st.not_after && st.not_after < st.time) bad(", "if (false) bad("),
    ("step 7 lifetime off", "if (st.not_after - st.time > maxLifetime) fail(", "if (false) fail("),
    ("step 11 off by one", "if (st.time > now + SKEW) fail(", "if (st.time >= now + SKEW) fail("),
    ("step 12 off by one", "if (st.not_after && now > st.not_after) fail(", "if (st.not_after && now >= st.not_after) fail("),
    ("step 13 future anchor accepted", "if (a.height > tip) fail(", "if (false) fail("),
    ("step 13 window off by one", "if (tip - a.height > a.window) fail(", "if (tip - a.height >= a.window) fail("),
    ("step 13 unknown height as mismatch", "'anchor-unknown-height'", "'anchor-mismatch'"),
    ("step 13 hash unchecked", "if (h !== a.hash) fail(", "if (false) fail("),
    ("step 14 outsiders not skipped", "if (!isObj(e) || typeof e.signer !== 'string' || !allowed.has(e.signer)) continue;",
     "if (!isObj(e)) continue;"),
    ("step 15 extra entry fields allowed", "!sameKeys(sig, SIG_KEYS) ||", ""),
    ("step 15 hex and lengths unchecked", "if (!isHex(sig.public, 2 * PK_LEN) || !isHex(sig.sig, 2 * SIG_LEN)) fail(", "if (false) fail("),
    ("step 15 key substitution unchecked", "if (e.public !== allowed.get(e.signer).public) fail(", "if (false) fail("),
    ("step 15 statements unchecked", "if (canonStr(e.statement) !== want) fail(", "if (false) fail("),
    ("step 15 v2 context ignored", "const ctxOf = (st) => (st.v === 1 ? undefined : CTX2);", "const ctxOf = (st) => undefined;"),
    ("step 16 duplicates counted", "if (!ok.includes(e.signer)) ok.push(e.signer);", "ok.push(e.signer);"),
    ("step 18 ledger ignored", "if (ledger && !ledger.claim(ph + ':' + st.nonce, st.not_after + SKEW)) fail(", "if (false) fail("),
    ("bundle: entry limit off by one", "|| b.signatures.length > MAX_ENTRIES)\n      fail('Bad bundle.', 'bad-bundle');",
     "|| b.signatures.length >= MAX_ENTRIES)\n      fail('Bad bundle.', 'bad-bundle');"),
]

RUNNER = r'''
import fs from 'fs'; import path from 'path';
const [dir, vec, chainDir] = process.argv.slice(2);
for (const f of ['vendor/xwing.noble.js', 'vendor/mldsa65.noble.js', 'chlohenpq.js', 'chlohensign.js']) await import(path.join(dir, f));
const S = globalThis.ChloHenSign, doc = JSON.parse(fs.readFileSync(vec)), fx = {};
const chainFor = (c) => { if (!c) return undefined; fx[c.fixture] ??= JSON.parse(fs.readFileSync(path.join(chainDir, c.fixture))); return S.fixtureChain(fx[c.fixture], c.tip); };
const caught = [];
for (const c of doc.cases) {
  const i = c.inputs, ledger = new S.Ledger(), got = [];
  for (let n = 0; n < (i.repeat || 1); n++) {
    try {
      if (i.kind === 'bundle') { const r = await S.verifyBundle(i.bundle_text, i.policy_text, { sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain), ledger, allowV1: !!i.allow_v1, maxLifetime: i.max_lifetime }); got.push({ ok: true, signed_by: r.signed_by }); }
      else { await S.verify(i.signature_text, { trusted: i.trusted, sha256: i.expect_sha256, network: i.network, now: i.now, chain: chainFor(i.chain) }); got.push({ ok: true }); }
    } catch (e) { got.push({ ok: false, code: e instanceof S.SignError ? e.code : 'CRASH' }); }
  }
  if (JSON.stringify(got) !== JSON.stringify(c.expected)) caught.push(c.name);
}
console.log(JSON.stringify(caught));
'''


def run(d, vec):
    out = subprocess.run(["node", str(d / "runner.mjs"), str(d), str(vec), str(HERE.parent / "chain")], capture_output=True, text=True)
    return json.loads(out.stdout) if out.returncode == 0 and out.stdout.strip() else ["(mutant failed to run)"]


def main():
    vec = HERE.parent / "chlohen-pq-sign-v2.json"
    survived, rows = [], []
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        shutil.copytree(B / "vendor", d / "vendor")
        shutil.copy(B / "chlohenpq.js", d / "chlohenpq.js")
        (d / "runner.mjs").write_text(RUNNER)
        (d / "chlohensign.js").write_text(SRC)
        base = run(d, vec)
        if base:
            print("the unmutated browser verifier already fails:", base)
            sys.exit(1)
        for name, old, new in MUTANTS:
            if SRC.count(old) != 1:
                print("MUTANT TEXT NOT FOUND EXACTLY ONCE (%d): %s" % (SRC.count(old), name))
                sys.exit(2)
            (d / "chlohensign.js").write_text(SRC.replace(old, new))
            caught = run(d, vec)
            rows.append((name, caught))
            if not caught:
                survived.append(name)
    for name, caught in rows:
        print(("CAUGHT    " if caught else "SURVIVED  ") + name.ljust(42) + ", ".join(caught[:3]) + (" ..." if len(caught) > 3 else ""))
    print("\n%d mutants, %d caught, %d survived" % (len(rows), len(rows) - len(survived), len(survived)))
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
