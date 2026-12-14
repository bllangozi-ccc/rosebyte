#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fixed test vectors for the ChloHen policy code (CHB1, CHP1, hash, fingerprint, short code). AiA (AI-assisted)."""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import bonsai_sign as BS  # noqa: E402
import chlohen_policy as P  # noqa: E402


def key(name, i):
    t = hashlib.blake2b(b"chlohen policy vectors|%s|%d" % (name.encode(), i), digest_size=60).digest()
    return BS.Key(t[:40], t[40:], BS.REGULAR).public


def batch(name, start, count):
    fp = P.seed_fingerprint(hashlib.sha256(b"vector seed " + name.encode()).digest())
    return P.make_batch("testnet", fp, 0, 0, start, [key(name, i) for i in range(start, start + count)])


def case(name, p):
    nonces = [hashlib.blake2b(b"vector nonce %d" % i, digest_size=32).digest() for i in range(len(p["cosigners"]))]
    coms = [P.sas_commit(n, c["seed_fingerprint"], c["account"]) for n, c in zip(nonces, p["cosigners"])]
    return {"name": name, "k": p["k"], "policy": P.encode_policy(p).hex(), "policy_hash": P.policy_hash(p).hex(),
            "fingerprint": P.fingerprint(p), "defined_indices": P.defined_indices(p),
            "commitments_of_addresses": [a["commitment"].hex() for a in P.addresses(p)],
            "sas_nonces": [n.hex() for n in nonces], "sas_commitments": [c.hex() for c in coms],
            "sas_code": P.sas_code(p, coms, nonces)}


A, B, C = batch("Alice", 0, 2), batch("Bob", 0, 2), batch("Carol", 0, 2)
p = P.new_policy("testnet", 2, [A, B, C])
B3 = batch("Bob", 0, 3)
out = {"title": "ChloHen policy code, draft vectors (a proposal for ZIP 48's open question; not part of ZIP 48)",
       "batches": {n: P.encode_batch(b).hex() for n, b in (("Alice", A), ("Bob", B), ("Carol", C), ("Bob_3_keys", B3))},
       "cases": [case("2-of-3, 2 keys each", p),
                 case("3-of-3, same batches", P.new_policy("testnet", 3, [A, B, C])),
                 case("2-of-3, Bob has one pending key", P.new_policy("testnet", 2, [A, B3, C]))],
       "note": "Testnet. Personalizations: ChloHen_PolicyV1, ChloHen_SASCommt, ChloHen_SAS_Code. AiA (AI-assisted)."}
path = os.path.join(HERE, "policy-vectors.json")
with open(path, "w") as f:
    json.dump(out, f, indent=1)
    f.write("\n")
for c in out["cases"]:
    print("%-34s %s  code %s" % (c["name"], c["fingerprint"], c["sas_code"]))
