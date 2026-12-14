#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the PCZT adapter (layer A): a 3-of-5 policy from ZIP 48 seeds, signers in separate copies, the combiner,
status, and the three rules of the finalizer. AiA (AI-assisted)."""
import copy
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chlohen_policy as P  # noqa: E402
import pczt_adapter as A  # noqa: E402
import zip48_keys as Z  # noqa: E402

ok = []


def check(name, cond):
    ok.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name, flush=True)


def refuses(f, *a, **kw):
    try:
        f(*a, **kw)
        return False
    except (A.AdapterError, P.PolicyError):
        return True


t0 = time.time()
NAMES = ("Alice", "Bob", "Carol", "Dave", "Eve")
seed = {n: hashlib.sha256(b"adapter test " + n.encode()).digest() for n in NAMES}
batches = [P.batch_from_seed(seed[n], "testnet", 0, 0, 2) for n in NAMES]
pol = P.new_policy("testnet", 3, batches)
addr = P.addresses(pol)[1]                                   # spend from index 1
origins = {b["keys"][1].hex(): {"seed_fingerprint": b["seed_fingerprint"].hex(), "account": 0, "index": 1, "mode": 0}
           for b in batches}
digest = hashlib.sha256(b"a stand-in ZIP 248 digest for the test").digest()
req = A.new_request("testnet", [{"body": addr["body"].hex(), "commitment": addr["commitment"].hex(),
                                 "digest": digest.hex(), "key_origins": origins}])
check("a signer without the policy is shown k = 3 and n = 5", A.summary_for_signer(req) == [{"input": 0, "k": 3, "n": 5}])

print("\nSigner (ZIP 48 conditions)")
copies = {n: A.sign(req, seed[n], 0, policy=pol) for n in ("Alice", "Carol", "Eve")}
check("Alice, Carol and Eve each sign their own copy", all(len(c["inputs"][0]["partial_signatures"]) == 1 for c in copies.values()))
check("a seed with no key in the request is refused", refuses(A.sign, req, hashlib.sha256(b"stranger").digest(), 0))
bad = copy.deepcopy(req)
k_alice = batches[0]["keys"][1].hex()
bad["inputs"][0]["key_origins"][k_alice] = dict(origins[k_alice], index=0)
check("refuses when the key at the stated origin is not the key the seed derives", refuses(A.sign, bad, seed["Alice"], 0))
other = P.new_policy("testnet", 2, batches)                  # same keys, k = 2
o_addr = P.addresses(other)[1]
req2 = A.new_request("testnet", [{"body": o_addr["body"].hex(), "commitment": o_addr["commitment"].hex(),
                                  "digest": digest.hex(), "key_origins": origins}])
check("without the policy, a signer would sign a 2-of-5 body with its key ...", A.sign(req2, seed["Bob"], 0) is not None)
check("... with the policy (3-of-5), it refuses: not the policy's body", refuses(A.sign, req2, seed["Bob"], 0, policy=pol))
unsorted = copy.deepcopy(req)
keys = sorted(b["keys"][1] for b in batches)
ub = b"".join(P.RS.push(k) + bytes([P.RS.OP_CHECKPQSIG if i == 0 else P.RS.OP_CHECKPQSIGADD])
              for i, k in enumerate(reversed(keys))) + bytes([0x53, P.RS.OP_NUMEQUAL])
unsorted["inputs"][0].update(body=ub.hex(), commitment=P.RS.commitment(ub).hex())
check("refuses a body with unsorted keys", refuses(A.sign, unsorted, seed["Alice"], 0))
wrongcom = copy.deepcopy(req)
wrongcom["inputs"][0]["commitment"] = "00" * 32
check("refuses a body that does not match the coin's commitment", refuses(A.sign, wrongcom, seed["Alice"], 0))

print("\nCombiner and status")
merged = A.combine(list(copies.values()))
st = A.status(merged)[0]
check("combined: 3 valid signatures of the 3 needed", len(st["valid"]) == 3 and st["k"] == 3 and not st["problems"])
clash = copy.deepcopy(copies["Alice"])
sig = bytearray.fromhex(clash["inputs"][0]["partial_signatures"][k_alice]); sig[5] ^= 1
clash["inputs"][0]["partial_signatures"][k_alice] = sig.hex()
check("refuses to combine two different signatures for one key", refuses(A.combine, [copies["Alice"], clash]))
check("refuses to combine copies of different transactions", refuses(A.combine, [copies["Alice"], A.sign(req2, seed["Bob"], 0)]))

print("\nSpend Finalizer")
scripts, _ = A.finalize(merged, "triage")
check("3-of-5 input script: 3 signatures, 2 empty items, ZIP 48 length",
      len(scripts[0]) == P.RS.threshold_input_script_len(5, 3, len(addr["body"])))
more = A.combine([merged, A.sign(req, seed["Bob"], 0, policy=pol)])
check("with 4 signatures, the finalizer uses exactly k = 3", len(A.finalize(more)[0][0]) == len(scripts[0]))

dmg = copy.deepcopy(more)                                     # Bob's signature damaged in transit
k_bob = batches[1]["keys"][1].hex()
s = bytearray.fromhex(dmg["inputs"][0]["partial_signatures"][k_bob]); s[200] ^= 1
dmg["inputs"][0]["partial_signatures"][k_bob] = s.hex()
check("damaged signature, strict: stops", refuses(A.finalize, dmg, "strict"))
check("damaged signature, resilient: pays with the other 3", A.finalize(dmg, "resilient")[1][0]["kind"] == "DAMAGED")
check("damaged signature, triage: pays with the other 3", len(A.finalize(dmg, "triage")[0]) == 1)

split = copy.deepcopy(merged)                                 # Dave signed a different payment
k_dave = batches[3]["keys"][1].hex()
d2 = hashlib.sha256(b"a different payment").digest()
dave_key = Z.zip48_key(seed["Dave"], "testnet", 0, 1)
split["inputs"][0]["partial_signatures"][k_dave] = dave_key.sign(d2, P.RS.CONTEXT).hex()
split["inputs"][0]["seen"][k_dave] = d2.hex()
check("split view, resilient: pays with Alice, Carol, Eve and misses the warning sign",
      A.finalize(split, "resilient")[1][0]["kind"] == "OTHER_PAYMENT")
check("split view, triage: STOPS although 3 valid signatures are there", refuses(A.finalize, split, "triage"))
check("status names the problem for the coordinator", A.status(split)[0]["problems"] == {k_dave: "OTHER_PAYMENT"})
check("2 signatures only: no rule finalizes", all(refuses(A.finalize, A.combine([copies["Alice"], copies["Carol"]]), r)
                                                  for r in A.RULES))
print("\n%d of %d checks pass (%.1f s)" % (sum(ok), len(ok), time.time() - t0))
sys.exit(0 if all(ok) else 1)
