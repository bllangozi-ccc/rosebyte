#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ZIP 48 own-key checks with keys derived on the ZIP 48 path from three test seeds. AiA (AI-assisted)."""
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chlohen_policy as P  # noqa: E402
import zip48_keys as Z  # noqa: E402

ok = []


def check(name, cond):
    ok.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name, flush=True)


def refuses(f, *a):
    try:
        f(*a)
        return False
    except (P.PolicyError, ValueError):
        return True


t0 = time.time()
seed = {n: hashlib.sha256(b"own key test " + n.encode()).digest() for n in ("Alice", "Bob", "Carol")}
A, B, C = (P.batch_from_seed(seed[n], "testnet", 0, 0, 2) for n in ("Alice", "Bob", "Carol"))
p = P.new_policy("testnet", 2, [A, B, C])
check("the ZIP 48 path refuses Mainnet while the context string is provisional",
      refuses(Z.zip48_key, seed["Alice"], "mainnet", 0, 0))
check("keys at index 0 and 1 differ, and differ between accounts and modes",
      len({A["keys"][0], A["keys"][1], Z.zip48_key(seed["Alice"], "testnet", 1, 0).public,
           Z.zip48_key(seed["Alice"], "testnet", 0, 0, 1).public}) == 4)
check("each wallet confirms its own keys at both indices",
      all(P.verify_own_keys(p, seed[n], 0) == [0, 1] for n in ("Alice", "Bob", "Carol")))
evil = {"network": "testnet", "k": 2, "cosigners": [dict(c, keys=list(c["keys"])) for c in p["cosigners"]]}
evil["cosigners"][0]["keys"][1] = Z.zip48_key(hashlib.sha256(b"Mallory").digest(), "testnet", 0, 1).public
check("Alice's wallet refuses a policy whose index-1 key for her was swapped", refuses(P.verify_own_keys, evil, seed["Alice"], 0))
check("Bob's wallet cannot see that (ZIP 48: each wallet checks only its own key)", P.verify_own_keys(evil, seed["Bob"], 0) == [0, 1])
check("... but the fingerprints of the two policies differ, so comparing them catches it", P.fingerprint(evil) != P.fingerprint(p))
check("a seed that is not a cosigner is refused", refuses(P.verify_own_keys, p, hashlib.sha256(b"x").digest(), 0))
q = P.add_batch(P.add_batch(P.add_batch(p, 0, P.batch_from_seed(seed["Alice"], "testnet", 0, 2, 1)), 1,
                P.batch_from_seed(seed["Bob"], "testnet", 0, 2, 1)), 2, P.batch_from_seed(seed["Carol"], "testnet", 0, 2, 1))
check("an update to 3 addresses: Alice checks only the new index 2", P.accept_update(p, q, seed["Alice"], 0) == [2])
# Known answers published by zakura-core/wallet-libraries (pq-keys, derivation.rs) for ZIP 48's Testnet example path,
# m_pq/48'/1'/0'/133273'/0'/(i', [01, mode]), seed bytes 0..31: BLAKE2b-256 of K || S. Read as data only.
ZAKURA = {(0, 0): "b011dfa90058cfc5e91c92b160099408beb7df6fb3f07e87e18caa7ea5ab2e62",
          (9, 0): "ad11148ef12938510bfa5eda7211c627d5e05cb6040b5e976283c3ae5989f902",
          (0, 1): "4af33563ccd6ac983c2d30e519e267364165e7616d9660677315b607384500f8"}
check("our ZIP 48 path gives Zakura's 6 known answers (Testnet and regtest, index 0 and 9, both modes)",
      all(hashlib.blake2b(Z.zip48_cryptovalue(bytes(range(32)), net, 0, i, m)[:60], digest_size=32).hexdigest() == w
          for net in ("testnet", "regtest") for (i, m), w in ZAKURA.items()))
print("\n%d of %d checks pass (%.1f s)" % (sum(ok), len(ok), time.time() - t0))
sys.exit(0 if all(ok) else 1)
