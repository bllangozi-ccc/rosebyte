#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the fixed ChloHen-PQ vectors (deterministic key and shares; the sealed parts are
decryption vectors made once, because KEM encapsulation is randomised). Run from rba2-archive/."""
import hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import chlohen_key as CK

def stream(label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"%s|%d" % (label, i)).digest(); i += 1
    return out[:n]

seed = stream(b"chlohen-pq vector 1 seed", 32)
r = stream(b"chlohen-pq vector 1 coefficients", 64)
need, total = 3, 5
coeffs = [[seed[b], r[2 * b], r[2 * b + 1]] for b in range(32)]
pub, secs = CK.new_pq_key(total, need, holders={1: "Treasury vault", 2: "CFO", 3: "CTO", 4: "Board escrow", 5: "Auditor"},
                          _fixed_seed=seed, _fixed_coeffs=coeffs)
pub["created"] = 1765324800
holder_seed = stream(b"chlohen-pq vector 1 holder", 32)
v = {"note": "ChloHen-PQ v1 vector: K=3 of N=5. Any 3 sections rebuild `seed`; its X-Wing public key must equal public.public.",
     "seed": seed.hex(), "coefficients_hex": [bytes(c).hex() for c in coeffs], "public": pub, "sections": secs,
     "holder_seed": holder_seed.hex(), "holder_public_fingerprint": CK.pq_fingerprint(CK.xwing_public(holder_seed))}
out = HERE / "chlohen-pq-v1.json"
if out.exists():                                   # keep the sealed decryption vectors stable
    old = json.loads(out.read_text()); v["sealed_section_2"] = old["sealed_section_2"]; v["sealed_message"] = old["sealed_message"]
else:
    v["sealed_section_2"] = CK.seal_section(secs[1], CK.xwing_public(holder_seed))
    v["sealed_message"] = {"plaintext": "ChloHen-PQ test message", "envelope": CK.seal(CK.xwing_public(seed), b"ChloHen-PQ test message", label="vector")}
out.write_text(json.dumps(v, indent=1) + "\n")
print("wrote", out)
