#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Differential fuzzing of ChloHen-PQ Sign v2: the Python and browser verifiers must give the same result
(accepted with the same signers, or refused with the same code) for every input, and neither may crash.

    python3 test-vectors/chlohen-pq/fuzz/differential_fuzz.py --cases 20000 --seed 1
writes fuzz-cases.jsonl (inputs + the Python result) next to this file, then runs
differential_fuzz.mjs, which checks the browser code against every line. Exit code 1 on any disagreement or crash.
Inputs start from the published vectors (real keys, policies, signatures, NU8 anchors) and are mutated at the
text, structure and meaning levels. Standard library only (plus the verifiers' own dependencies).
"""
import argparse
import copy
import json
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent                       # rba2-archive/
sys.path.insert(0, str(ROOT))
import chlohen_sign as S  # noqa: E402

VEC = json.loads((HERE.parent / "chlohen-pq-sign-v2.json").read_text())
FIX = {n: json.loads((HERE.parent / "chain" / n).read_text()) for n in ("zcash-testnet.json", "zcash-mainnet.json")}
EDGE_INTS = [0, 1, 10, 143, 144, 145, 100000, 100001, 1765580400, 1765584000, 2 ** 53 - 1, 2 ** 53, 2 ** 64]
EDGE_TEXT = ["", "a", "é", "\x7f", " ", "\U0001F680" * 300, "\U0001F680" * 301, "x" * 40, "x" * 41, '"\\', "\x00",
             "A" * 64, "0" * 32, "0" * 64, "F" * 64, "none", "zcash:" + "0" * 32, "Zcash:" + "0" * 32, "a" * 17 + ":" + "0" * 32]


def run_py(inp):
    chain = S.FixtureChain(FIX[inp["chain"]["fixture"]], inp["chain"]["tip"]) if inp.get("chain") else None
    ledger = S.Ledger()
    out = []
    for _ in range(inp.get("repeat", 1)):
        try:
            if inp["kind"] == "bundle":
                r = S.verify_bundle(inp["bundle_text"], inp["policy_text"], sha256=inp.get("expect_sha256"), network=inp["network"],
                                    now=inp["now"], chain=chain, ledger=ledger, allow_v1=inp.get("allow_v1", False),
                                    max_lifetime=inp.get("max_lifetime", S.MAX_LIFETIME))
                out.append({"ok": True, "signed_by": r["signed_by"]})
            else:
                S.verify(inp["signature_text"], trusted=inp.get("trusted"), sha256=inp.get("expect_sha256"), network=inp["network"],
                         now=inp["now"], chain=chain)
                out.append({"ok": True})
        except S.SignError as e:
            out.append({"ok": False, "code": e.code})
        except Exception as e:                                  # any other exception is a bug
            out.append({"ok": False, "code": "CRASH:%s:%s" % (type(e).__name__, e)})
    return out


def rand_value(rng, depth=0):
    r = rng.random()
    if r < 0.25:
        return rng.choice(EDGE_INTS)
    if r < 0.45:
        return rng.choice(EDGE_TEXT)
    if r < 0.55:
        return rng.choice([True, False, None])
    if r < 0.65 and depth < 3:
        return [rand_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    if r < 0.75 and depth < 3:
        return {rng.choice(["v", "time", "hash", "x", "signer", "__proto__"]): rand_value(rng, depth + 1)}
    return rng.choice(EDGE_TEXT + [str(i) for i in EDGE_INTS])


def mutate_obj(rng, obj, depth=0):
    """One structural change somewhere inside obj (a dict or list), in place."""
    if isinstance(obj, dict) and obj:
        k = rng.choice(sorted(obj))
        r = rng.random()
        if r < 0.15:
            del obj[k]
        elif r < 0.25:
            obj[rng.choice(["extra", "note", k + "x", "signer", "v"])] = rand_value(rng)
        elif r < 0.75 and isinstance(obj[k], (dict, list)) and obj[k] and depth < 4:
            mutate_obj(rng, obj[k], depth + 1)
        elif isinstance(obj[k], str) and len(obj[k]) in (32, 64, 3904, 6618) and rng.random() < 0.5:
            s = obj[k]
            obj[k] = rng.choice([s.upper(), s[:-1], s + "0", s[:-2] + ("00" if s[-2:] != "00" else "11"), s[::-1]])
        elif isinstance(obj[k], int) and not isinstance(obj[k], bool) and rng.random() < 0.6:
            obj[k] = rng.choice([obj[k] + 1, obj[k] - 1, 0, obj[k] * 2] + EDGE_INTS)
        else:
            obj[k] = rand_value(rng)
    elif isinstance(obj, list) and obj:
        i = rng.randrange(len(obj))
        r = rng.random()
        if r < 0.2:
            obj.pop(i)
        elif r < 0.35:
            obj.insert(rng.randrange(len(obj) + 1), copy.deepcopy(rng.choice(obj)))
        elif r < 0.45:
            obj.insert(rng.randrange(len(obj) + 1), rand_value(rng))
        elif r < 0.55 and len(obj) > 1:
            j = rng.randrange(len(obj))
            obj[i], obj[j] = obj[j], obj[i]
        elif isinstance(obj[i], (dict, list)) and depth < 4:
            mutate_obj(rng, obj[i], depth + 1)
        else:
            obj[i] = rand_value(rng)


def mutate_text(rng, t):
    """One change to the file text itself."""
    r = rng.random()
    if r < 0.12:
        i = rng.randrange(len(t))
        return t[:i] + chr(rng.choice([32, 34, 44, 48, 49, 58, 91, 93, 123, 125, 92, 0x7f, 0xe9])) + t[i + 1:]
    if r < 0.22:
        return t[:rng.randrange(len(t))]
    if r < 0.32:
        import re
        nums = list(re.finditer(r'(?<=[:\[,])\d+(?=[,\]}])', t))
        if nums:
            m = rng.choice(nums)
            new = rng.choice([m.group() + ".0", m.group() + "e0", "-" + m.group(), "0" + m.group(), "-0", m.group() + "0",
                              "1E5", str(2 ** 53), str(2 ** 53 - 1)])
            return t[:m.start()] + new + t[m.end():]
    if r < 0.42:
        import re
        keys = list(re.finditer(r'"([a-z_]+)":', t))
        if keys:
            m = rng.choice(keys)
            j = t.find(",", m.end())
            if j > 0:
                return t[:j] + "," + m.group() + "0" + t[j:]
    if r < 0.50:
        return rng.choice(["﻿", " ", "\n", "\t", ""]) + t + rng.choice(["", " ", "\n", "x", "}"])
    if r < 0.58:
        i = t.find('"label":"')
        if i >= 0:
            esc = rng.choice(["\\ud800", "\\udfff", "\\ud83d\\ude80", "\\u00e9", "\\u007f", "\\/", "\\u0000", "\\uD83D\\uDE80", "\\x41"])
            return t[:i + 9] + esc + t[i + 9:]
    if r < 0.64:
        d = rng.choice([63, 64, 65])
        return t[:-1] + ',"deep":' + "[" * (d - 1) + "]" * (d - 1) + "}" if t.endswith("}") else t
    if r < 0.70:
        return t.replace(",", ", ").replace(":", " : ")
    return t


def gen_case(rng):
    base = copy.deepcopy(rng.choice([c for c in VEC["cases"] if c["inputs"]["kind"] == ("bundle" if rng.random() < 0.85 else "signature")]))
    inp = base["inputs"]
    key = "bundle_text" if inp["kind"] == "bundle" else "signature_text"
    target = rng.random()
    try:
        if target < 0.45:                                       # structural change to the main file
            obj = json.loads(inp[key])
            for _ in range(rng.randint(1, 3)):
                mutate_obj(rng, obj)
            inp[key] = json.dumps(obj, sort_keys=rng.random() < 0.7, separators=(",", ":"), ensure_ascii=rng.random() < 0.8)
        elif target < 0.70:                                     # text change to the main file
            for _ in range(rng.randint(1, 2)):
                inp[key] = mutate_text(rng, inp[key])
        elif target < 0.80 and inp["kind"] == "bundle":         # change the policy
            obj = json.loads(inp["policy_text"])
            mutate_obj(rng, obj)
            if rng.random() < 0.5:
                obj["id"] = S.policy_hash(obj)[:32] if isinstance(obj, dict) else None
            inp["policy_text"] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    except (ValueError, TypeError, AttributeError):
        pass
    r = rng.random()                                            # and sometimes change the verifier's side
    if r < 0.08:
        inp["now"] = rng.choice([inp["now"] + 3600, inp["now"] - 400, 1765580400 + 3601, 0, 2 ** 53 - 1])
    elif r < 0.14:
        inp["network"] = rng.choice(["none", VEC["network_ids"]["testnet"], VEC["network_ids"]["mainnet"]])
    elif r < 0.20:
        inp["chain"] = rng.choice([None, {"fixture": "zcash-testnet.json", "tip": rng.choice([5, 10, 280001, 290000, 100400, 4726001, 4741191])},
                                   {"fixture": "zcash-mainnet.json", "tip": 5}])
    elif r < 0.24:
        inp.pop("expect_sha256", None)
    elif r < 0.28:
        inp["max_lifetime"] = rng.choice([0, 600, 3600, 3599, 2592000])
    elif r < 0.31 and inp["kind"] == "bundle":
        inp["repeat"] = 2
    elif r < 0.34 and inp["kind"] == "bundle":
        inp["allow_v1"] = True
    return inp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    path = HERE / "fuzz-cases.jsonl"
    crashes = 0
    codes = {}
    with open(path, "w") as f:
        for n in range(a.cases):
            inp = gen_case(rng)
            res = run_py(inp)
            for r in res:
                k = "ok" if r["ok"] else r["code"]
                codes[k] = codes.get(k, 0) + 1
                crashes += (not r["ok"]) and r["code"].startswith("CRASH")
            f.write(json.dumps({"n": n, "inputs": inp, "python": res}, ensure_ascii=True) + "\n")
    print("python: %d cases, %d crashes; results: %s" % (a.cases, crashes, ", ".join("%s %d" % kv for kv in sorted(codes.items(), key=lambda kv: -kv[1]))))
    js = subprocess.run(["node", str(HERE / "differential_fuzz.mjs"), str(path)])
    sys.exit(1 if crashes or js.returncode else 0)


if __name__ == "__main__":
    main()
