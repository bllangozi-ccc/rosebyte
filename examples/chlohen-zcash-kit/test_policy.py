#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for chlohen_policy.py, with real Bonsai keys (RBonsai). AiA (AI-assisted)."""
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import bonsai_sign as BS  # noqa: E402
import chlohen_policy as P  # noqa: E402

ok = []


def check(name, cond):
    ok.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name, flush=True)


def refuses(f, *a):
    try:
        f(*a)
        return False
    except P.PolicyError:
        return True


def key(name, i):
    t = hashlib.blake2b(b"chlohen policy tests|%s|%d" % (name.encode(), i), digest_size=60).digest()
    return BS.Key(t[:40], t[40:], BS.REGULAR).public


SEEDS = {n: hashlib.sha256(b"test seed " + n.encode()).digest() for n in ("Alice", "Bob", "Carol", "Mallory")}
FP = {n: P.seed_fingerprint(s) for n, s in SEEDS.items()}


def batch(name, start, count, account=0):
    return P.make_batch("testnet", FP[name], account, 0, start, [key(name, i) for i in range(start, start + count)])


t0 = time.time()
A, B, C = batch("Alice", 0, 3), batch("Bob", 0, 3), batch("Carol", 0, 3)

print("1. Batches (CHB1)")
enc = P.encode_batch(A)
check("encoding: 50 bytes of fields, a 1-byte count and 3 keys", len(enc) == 50 + 1 + 120)
check("decodes to the same batch", P.decode_batch(enc, "testnet") == A)
check("refuses a batch for another network", refuses(P.decode_batch, enc, "mainnet"))
check("refuses a truncated batch", refuses(P.decode_batch, enc[:-1], "testnet"))
check("refuses a non-minimal key count", refuses(P.decode_batch, enc[:50] + b"\xfd\x03\x00" + enc[51:], "testnet"))
check("refuses mode 2, account 2^31, an empty batch, a repeated key",
      refuses(P.make_batch, "testnet", FP["Alice"], 0, 2, 0, A["keys"])
      and refuses(P.make_batch, "testnet", FP["Alice"], 2 ** 31, 0, 0, A["keys"])
      and refuses(P.make_batch, "testnet", FP["Alice"], 0, 0, 0, [])
      and refuses(P.make_batch, "testnet", FP["Alice"], 0, 0, 0, [A["keys"][0]] * 2))

print("\n2. Policies (CHP1), hash and fingerprint")
p = P.new_policy("testnet", 2, [A, B, C])
fp = P.fingerprint(p)
check("fingerprint is 8 groups of 4 base32 characters: " + fp, len(fp) == 39 and fp.count("-") == 7)
check("same batches give the same fingerprint", P.fingerprint(P.new_policy("testnet", 2, [A, B, C])) == fp)
check("a different threshold gives a different fingerprint (ZIP 48: wallets can disagree on k)",
      P.fingerprint(P.new_policy("testnet", 3, [A, B, C])) != fp)
p_swapped = P.new_policy("testnet", 2, [B, A, C])
check("another cosigner order is another policy (ZIP 48: the order names the cosigners) ...",
      P.fingerprint(p_swapped) != fp)
check("... even though its addresses are the same (sorted keys)",
      [x["commitment"] for x in P.addresses(p_swapped)] == [x["commitment"] for x in P.addresses(p)])
check("refuses 1 cosigner, 21 cosigners, k = 0 and k > n",
      refuses(P.new_policy, "testnet", 1, [A])
      and refuses(P.new_policy, "testnet", 2, [batch("Alice", 0, 1, a) for a in range(21)])
      and refuses(P.new_policy, "testnet", 0, [A, B]) and refuses(P.new_policy, "testnet", 3, [A, B]))
check("refuses a first batch that does not start at index 0", refuses(P.new_policy, "testnet", 2, [A, batch("Bob", 1, 2)]))
check("refuses two cosigners with the same seed and account", refuses(P.new_policy, "testnet", 2, [A, batch("Alice", 0, 3)]))
check("refuses a key that another cosigner also lists",
      refuses(P.new_policy, "testnet", 2, [A, P.make_batch("testnet", FP["Bob"], 0, 0, 0, [B["keys"][0], A["keys"][2]])]))

print("\n3. The case reported on zcash/zips#1542: same addresses, different pending keys")
B_long = batch("Bob", 0, 5)                       # Bob has supplied 5 keys; Alice and Carol 3: indices 0-2 defined
B_mal = P.make_batch("testnet", FP["Bob"], 0, 0, 0, B["keys"] + [key("Mallory", 3), key("Mallory", 4)])
p1, p2 = P.new_policy("testnet", 2, [A, B_long, C]), P.new_policy("testnet", 2, [A, B_mal, C])
same_addr = [x["commitment"] for x in P.addresses(p1)] == [x["commitment"] for x in P.addresses(p2)]
check("both wallets show the same 3 addresses", same_addr and P.defined_indices(p1) == 3)
check("the fingerprints differ, so comparing them catches it", P.fingerprint(p1) != P.fingerprint(p2))
s1 = P.summary(p1)
check("summary: 3 addresses defined, 2 pending keys", s1["defined"] == 3 and s1["pending"] == 2)

print("\n4. Updates (append only)")
q = P.add_batch(p, 1, batch("Bob", 3, 2))
check("Bob appends indices 3-4: accepted, still 3 addresses until the others follow",
      P.check_update(p, q) and P.defined_indices(q) == 3)
q2 = P.add_batch(P.add_batch(q, 0, batch("Alice", 3, 2)), 2, batch("Carol", 3, 2))
check("after Alice and Carol append too, 5 addresses, and the first 3 are unchanged",
      P.defined_indices(q2) == 5 and [x["commitment"] for x in P.addresses(q2)][:3]
      == [x["commitment"] for x in P.addresses(p)])
check("refuses a batch with a gap", refuses(P.add_batch, p, 1, batch("Bob", 4, 1)))
check("refuses a batch that overlaps", refuses(P.add_batch, p, 1, batch("Bob", 2, 2)))
check("refuses a batch from another account", refuses(P.add_batch, p, 1, batch("Bob", 3, 1, account=7)))
check("refuses a pending key copied from another cosigner",
      refuses(P.add_batch, q, 0, P.make_batch("testnet", FP["Alice"], 0, 0, 3, [q["cosigners"][1]["keys"][3]])))
bad = json.loads(json.dumps({"network": "testnet", "k": 2, "cosigners": [
    dict(c, seed_fingerprint=c["seed_fingerprint"].hex(), keys=[k.hex() for k in c["keys"]]) for c in q["cosigners"]]}))
bad = {"network": "testnet", "k": 2, "cosigners": [
    dict(c, seed_fingerprint=bytes.fromhex(c["seed_fingerprint"]), keys=[bytes.fromhex(k) for k in c["keys"]])
    for c in bad["cosigners"]]}
bad["cosigners"][1]["keys"][1] = key("Mallory", 1)
check("refuses an update that replaces an accepted key", refuses(P.check_update, p, bad))
check("refuses an update that changes the threshold", refuses(P.check_update, p, dict(q, k=3)))

print("\n5. Short code: commit, then reveal")
nonces = [P.sas_nonce() for _ in range(3)]
coms = [P.sas_commit(nn, c["seed_fingerprint"], c["account"]) for nn, c in zip(nonces, p["cosigners"])]
code = P.sas_code(p, coms, nonces)
check("two wallets with the same policy read the same 9 digits: " + code,
      P.sas_code(P.new_policy("testnet", 2, [A, B, C]), coms, nonces) == code)
check("a wallet with another policy reads different digits", P.sas_code(P.new_policy("testnet", 3, [A, B, C]), coms, nonces) != code)
check("a nonce that does not match its commitment stops the setup",
      refuses(P.sas_code, p, coms, [nonces[0], P.sas_nonce(), nonces[2]]))

print("\n6. Why the short code needs the commit-then-reveal step")
# Without nonces, a short code is just the policy hash cut short. A cheating cosigner can try pending keys until
# its policy and the honest one share a short code. Demonstrated here at 16 bits; at 30 bits it is ~10^9 hashes.
target = P.policy_hash(p1)[:2]
tries = 0
while True:
    tries += 1
    fake = os.urandom(40)
    cheat = P.new_policy("testnet", 2, [A, P.make_batch("testnet", FP["Bob"], 0, 0, 0, B["keys"] + [fake]), C])
    if P.policy_hash(cheat)[:2] == target:
        break
check("without nonces: a cheat matched a 16-bit code after %d tries of one fake pending key" % tries,
      P.fingerprint(cheat) != P.fingerprint(p1))
# With commit-then-reveal, the cheat must fix its keys before the honest nonces are known, so it cannot search.
n2 = [P.sas_nonce() for _ in range(3)]
c2 = [P.sas_commit(nn, c["seed_fingerprint"], c["account"]) for nn, c in zip(n2, p1["cosigners"])]
check("with commit-then-reveal: the same cheat gets a different code", P.sas_code(cheat, c2, n2) != P.sas_code(p1, c2, n2))

print("\n7. Addresses")
ad = P.addresses(p)
check("index 0 body is the ZIP 48 body of the three index-0 keys, 128 bytes",
      len(ad[0]["body"]) == 128 and ad[0]["body"] == P.RS.zip48_body([A["keys"][0], B["keys"][0], C["keys"][0]], 2)[1])
check("every address has its own keys and commitment", len({x["commitment"] for x in ad}) == 3)

print("\n%d of %d checks pass (%.1f s)" % (sum(ok), len(ok), time.time() - t0))
sys.exit(0 if all(ok) else 1)
