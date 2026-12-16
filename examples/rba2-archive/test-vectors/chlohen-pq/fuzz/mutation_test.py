#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation testing of the v2 vectors: each check in chlohen_sign.py is switched off or bent, one at a time, and the
vectors must catch it (at least one case gives a different result). A mutant that survives is a check no vector
tests. (The explicit byte-order-mark check is not mutated: Python's json module refuses a BOM by itself, so that
mutant would be equivalent, and the bad-json-bom vector covers both.) Each mutant runs in its own process against a temporary copy; the real file is never changed.

    python3 test-vectors/chlohen-pq/fuzz/mutation_test.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
SRC = (ROOT / "chlohen_sign.py").read_text()

# (name, exact text in chlohen_sign.py, replacement). Each text must occur exactly once (or `count` times).
MUTANTS = [
    ("parse: duplicate keys allowed", 'raise _NonCanonical("duplicate key %r" % k)', "pass"),
    ("parse: negative numbers allowed", 'raise _NonCanonical("negative number")', "pass"),
    ("parse: fractions and exponents allowed", 'raise _NonCanonical("number %s is not a plain integer" % lexeme)', "return int(float(lexeme))"),
    ("parse: lone surrogates allowed", "    if _lone_surrogate(value):", "    if False:"),
    ("parse: no depth limit", "    if _too_deep(data):", "    if False:"),
    ("hex: upper case accepted", "set(s) <= _HEX", "set(s.lower()) <= _HEX"),
    ("int: booleans count as integers", "isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= MAX_INT",
     "isinstance(x, int) and 0 <= x <= MAX_INT"),
    ("int: no upper bound", "and 0 <= x <= MAX_INT", "and 0 <= x"),
    ("text: lengths in UTF-16 units", "lo <= len(x) <= hi", "lo <= len(x.encode('utf-16-le')) // 2 <= hi"),
    ("statement: extra fields allowed", 'if set(st) != (V1_KEYS if st["v"] == 1 else V2_KEYS):',
     'if not (V1_KEYS if st["v"] == 1 else V2_KEYS) <= set(st):'),
    ("statement: label length unchecked", 'if not _text(st["label"], 0, 300):', 'if not isinstance(st["label"], str):'),
    ("statement: not_after before time allowed", 'if st["not_after"] and st["not_after"] < st["time"]:', "if False:"),
    ("statement: not_after == time refused", 'if st["not_after"] and st["not_after"] < st["time"]:',
     'if st["not_after"] and st["not_after"] <= st["time"]:'),
    ("statement: network grammar unchecked", 'if not network_ok(st["network"]):', 'if not isinstance(st["network"], str):'),
    ("policy: holder unchecked", 'or ("holder" in s and not _text(s["holder"], 0, 120))):', "):"),
    ("policy: id unchecked", 'if policy_hash(p)[:32] != p["id"]:', "if False:"),
    ("policy: fingerprints unchecked", 'if fingerprint(bytes.fromhex(s["public"]), s["suite"]) != s["key"]:', "if False:"),
    ("policy: order unchecked", "if any(a >= b for a, b in zip(keys, keys[1:], strict=False)):", "if False:"),
    ("policy: threshold unchecked", 'if not 1 <= p["need"] <= len(keys) <= 64:', "if False:"),
    ("request: content not required", "if content is None and sha256 is None:", "if False:"),
    ("bundle: v1 always allowed", "        if not allow_v1:", "        if False:"),
    ("bundle: extra fields allowed", 'if (set(b) != BUNDLE_KEYS or b["format"] != BUNDLE2_FMT', 'if (not BUNDLE_KEYS <= set(b) or b["format"] != BUNDLE2_FMT'),
    ("bundle: entry limit off", 'or not isinstance(b["signatures"], list) or len(b["signatures"]) > MAX_ENTRIES):',
     'or not isinstance(b["signatures"], list)):'),
    ("bundle: entry limit off by one", 'or not isinstance(b["signatures"], list) or len(b["signatures"]) > MAX_ENTRIES):',
     'or not isinstance(b["signatures"], list) or len(b["signatures"]) >= MAX_ENTRIES):'),
    ("bundle: policy hash unchecked", '    if b["policy"] != ph:', "    if False:"),
    ("bundle: v1 statement accepted in v2 bundle", 'st = check_statement(b["statement"], version=2)', 'st = check_statement(b["statement"])'),
    ("step 5 off", '    if st["policy"] != ph:                                                                  # 5', "    if False:"),
    ("step 6 off", '    if not st["not_after"]:                                                                 # 6', "    if False:"),
    ("step 7 off", '    if st["not_after"] - st["time"] > max_lifetime:                                         # 7', "    if False:"),
    ("step 7 off by one", 'if st["not_after"] - st["time"] > max_lifetime:', 'if st["not_after"] - st["time"] >= max_lifetime:'),
    ("step 8 off", '    if expect != st["sha256"]:                                                              # 8', "    if False:"),
    ("step 9 off", '    if st["network"] != (network or "none"):                                                # 9', "    if False:"),
    ("step 10 off", '    if st["network"] != "none" and st["anchor"] is None:                                    # 10', "    if False:"),
    ("step 11 off", 'if st["time"] > now + SKEW:', "if False:"),
    ("step 11 off by one", 'if st["time"] > now + SKEW:', 'if st["time"] >= now + SKEW:'),
    ("step 12 off", 'if st["not_after"] and now > st["not_after"]:', "if False:"),
    ("step 12 off by one", 'if st["not_after"] and now > st["not_after"]:', 'if st["not_after"] and now >= st["not_after"]:'),
    ("step 13 no chain view accepted", "        if chain is None:", "        if False:"),
    ("step 13 future anchor accepted", '        if a["height"] > tip:', "        if False:"),
    ("step 13 old anchor accepted", '        if tip - a["height"] > a["window"]:', "        if False:"),
    ("step 13 window off by one", '        if tip - a["height"] > a["window"]:', '        if tip - a["height"] >= a["window"]:'),
    ("step 13 unknown height as mismatch", '            raise SignError("your chain view has no block at height %d" % a["height"], "anchor-unknown-height")',
     '            raise SignError("x", "anchor-mismatch")'),
    ("step 13 hash unchecked", '        if h != a["hash"]:', "        if False:"),
    ("step 14 outsiders not skipped", 'and isinstance(e.get("signer"), str) and e["signer"] in allowed]', "]"),
    ("step 15 extra entry fields allowed", "set(sig) != SIG_KEYS", "not SIG_KEYS <= set(sig)"),
    ("step 15 suite unchecked", '    if sig["suite"] not in SUITES:', "    if False:"),
    ("step 15 hex and lengths unchecked", 'if not (_hex(sig["public"], 2 * MLDSA65_PK) and _hex(sig["sig"], 2 * MLDSA65_SIG)):', "if False:"),
    ("step 15 key substitution unchecked", '        if e["public"] != allowed[e["signer"]]["public"]:', "        if False:"),
    ("step 15 statements compared as objects", 'if canon(e["statement"]) != want:', 'if e["statement"] != st:'),
    ("step 15 statements unchecked", 'if canon(e["statement"]) != want:', "if False:"),
    ("step 15 ML-DSA skipped", 'key.verify(raw, msg) if st["v"] == 1 else key.verify(raw, msg, CTX2)', "pass"),
    ("step 15 v2 context ignored", 'key.verify(raw, msg) if st["v"] == 1 else key.verify(raw, msg, CTX2)', "key.verify(raw, msg)"),
    ("step 16 duplicates counted", '        if e["signer"] not in ok:', "        if True:"),
    ("step 17 threshold off", '    if len(ok) < policy["need"]:                                                            # 17', "    if False:"),
    ("step 18 ledger ignored", 'if ledger is not None and not ledger.claim(ph + ":" + st["nonce"], st["not_after"] + SKEW):', "if False:"),
    ("lone: signer fingerprint unchecked", '    if fingerprint(pk, sig["suite"]) != sig["signer"]:', "    if False:"),
    ("lone: trusted key unchecked", '        if sig["signer"] not in want:', "        if False:"),
]

RUNNER = r'''
import json, sys
sys.path.insert(0, sys.argv[1]); sys.path.insert(1, sys.argv[2])
import chlohen_sign as S
V = json.load(open(sys.argv[3]))
FIX = {}
def chain_for(c):
    if not c: return None
    FIX.setdefault(c["fixture"], json.load(open(sys.argv[4] + "/" + c["fixture"])))
    return S.FixtureChain(FIX[c["fixture"]], c["tip"])
caught = []
for case in V["cases"]:
    i = case["inputs"]; ledger = S.Ledger(); got = []
    for _ in range(i.get("repeat", 1)):
        try:
            if i["kind"] == "bundle":
                r = S.verify_bundle(i["bundle_text"], i["policy_text"], sha256=i.get("expect_sha256"), network=i["network"], now=i["now"],
                                    chain=chain_for(i.get("chain")), ledger=ledger, allow_v1=i.get("allow_v1", False),
                                    max_lifetime=i.get("max_lifetime", S.MAX_LIFETIME))
                got.append({"ok": True, "signed_by": r["signed_by"]})
            else:
                S.verify(i["signature_text"], trusted=i.get("trusted"), sha256=i.get("expect_sha256"), network=i["network"],
                         now=i["now"], chain=chain_for(i.get("chain")))
                got.append({"ok": True})
        except S.SignError as e:
            got.append({"ok": False, "code": e.code})
        except Exception as e:
            got.append({"ok": False, "code": "CRASH"})
    if got != case["expected"]:
        caught.append(case["name"])
print(json.dumps(caught))
'''


def main():
    vec = HERE.parent / "chlohen-pq-sign-v2.json"
    survived, rows = [], []
    with tempfile.TemporaryDirectory() as d:
        runner = Path(d) / "runner.py"
        runner.write_text(RUNNER)
        mdir = Path(d) / "m"
        mdir.mkdir()
        # the unmutated code must pass every case
        (mdir / "chlohen_sign.py").write_text(SRC)
        base = json.loads(subprocess.run([sys.executable, "-I", str(runner), str(mdir), str(ROOT), str(vec), str(HERE.parent / "chain")],
                                         capture_output=True, text=True, check=True).stdout)
        if base:
            print("the unmutated verifier already fails:", base)
            sys.exit(1)
        for name, old, new in MUTANTS:
            n = SRC.count(old)
            if n != 1:
                print("MUTANT TEXT NOT FOUND EXACTLY ONCE (%d): %s" % (n, name))
                sys.exit(2)
            (mdir / "chlohen_sign.py").write_text(SRC.replace(old, new))
            out = subprocess.run([sys.executable, "-I", str(runner), str(mdir), str(ROOT), str(vec), str(HERE.parent / "chain")],
                                 capture_output=True, text=True)
            caught = json.loads(out.stdout) if out.returncode == 0 and out.stdout.strip() else ["(mutant failed to run)"]
            rows.append((name, caught))
            if not caught:
                survived.append(name)
    for name, caught in rows:
        print(("CAUGHT    " if caught else "SURVIVED  ") + name.ljust(48) + (", ".join(caught[:3]) + (" ..." if len(caught) > 3 else "")))
    print("\n%d mutants, %d caught, %d survived" % (len(rows), len(rows) - len(survived), len(survived)))
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
