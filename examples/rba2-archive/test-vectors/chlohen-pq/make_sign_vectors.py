#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the fixed ChloHen-PQ Sign vector. Keys and sections are deterministic; ML-DSA signing is
hedged (randomised), so the signatures are verify-only vectors made once and kept. Run from rba2-archive/."""
import hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import chlohen_sign as S

def stream(label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"%s|%d" % (label, i)).digest(); i += 1
    return out[:n]

out = HERE / "chlohen-pq-sign-v1.json"
old = json.loads(out.read_text()) if out.exists() else {}
keys = []
for i, name in enumerate(("Director A", "Director B", "Director C")):
    seed = stream(b"chlohen-pq-sign vector seed %d" % i, 32)
    r = stream(b"chlohen-pq-sign vector coefficients %d" % i, 32)
    coeffs = [[seed[b], r[b]] for b in range(32)]                       # 2-of-3 split
    pub, secs = S.new_sign_key(3, 2, {1: name + " (laptop)", 2: name + " (safe)", 3: name + " (solicitor)"},
                               _fixed_seed=seed, _fixed_coeffs=coeffs)
    pub["created"] = 1765324800
    keys.append({"seed": seed.hex(), "public": pub, "sections": secs})
content = b"Pay 12.5 BTC from treasury to cold wallet bc1q... per board minute 2026-12-10"
st = S.statement(content, label="treasury-transfer-0001", purpose="approve", when=1765324800)
policy = S.new_policy("Treasury: 2 of 3 directors", 2, [k["public"] for k in keys])
v = {"note": "ChloHen-PQ Sign v1 vector. Three ML-DSA-65 signing keys, each backed up 2-of-3; a 2-of-3 approval policy; "
             "a statement; one signature per key (verify-only: ML-DSA signing is randomised); a bundle of keys 1 and 3.",
     "keys": keys, "content_hex": content.hex(), "statement": st, "policy": policy}
if old.get("signatures"):
    v["signatures"] = old["signatures"]
else:
    v["signatures"] = [S.sign(bytes.fromhex(k["seed"]), st) for k in keys]
v["bundle"] = S.bundle(policy, [v["signatures"][0], v["signatures"][2]])
out.write_text(json.dumps(v, indent=1) + "\n")
print("wrote", out)
