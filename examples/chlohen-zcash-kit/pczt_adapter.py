#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen PCZT adapter, layer A: the ZIP 48 Revision 1 roles for PQ threshold inputs, on the data a PCZT v3 PQ input
carries (body, commitment, signature digest, per-key key origins, per-key partial signatures).

  sign(request, seed, account, policy=None)   ZIP 48 "PQ transaction construction": the signer conditions, then a
                                              Bonsai signature for each input the seed has a key in
  combine(requests)                           merge the per-key signature maps; refuse two different signatures
                                              for one key (ZIP 48, as ZIP 374 requires of a Combiner)
  status(request)                             per input: which keys have a valid signature, and how many are needed
  finalize(request, rule)                     exactly k signatures per input, chosen by the wallet's rule for bad
                                              approvals (strict, resilient or triage), then the ZIP 48 input script

Layer B, a bridge to PCZT bytes, waits for a release of the PQ PCZT format (librustzcash main, unreleased).
Testnet only. Not audited. AiA (AI-assisted). Jack n Rose.
"""
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import bonsai_ref as B  # noqa: E402
import chlohen_policy as P  # noqa: E402
import rozec_script as RS  # noqa: E402
import zip48_keys as Z  # noqa: E402

FORMAT = "chlohen-pq-request-1"
RULES = ("strict", "resilient", "triage")


class AdapterError(ValueError):
    pass


# ---------------------------------------------------------------- the request

def new_request(network, inputs):
    """inputs: dicts with body, commitment, digest (the input's ZIP 248 signature digest) and key_origins
    {public key hex: {seed_fingerprint, account, index, mode}}; all bytes as hex."""
    return {"format": FORMAT, "network": network,
            "inputs": [dict(x, partial_signatures={}, seen={}) for x in inputs]}


def dump(req):
    return json.dumps(req, indent=1, sort_keys=True)


def parse_threshold_body(body):
    """Return (keys in body order, k) if body has the ZIP 48 template shape, else raise. Keys may be unsorted here:
    consensus accepts any order, and the signer checks the order separately."""
    keys, i = [], 0
    while i + 42 <= len(body) and body[i] == 0x28:
        keys.append(body[i + 1:i + 41])
        if body[i + 41] != (RS.OP_CHECKPQSIG if not keys[:-1] else RS.OP_CHECKPQSIGADD):
            raise AdapterError("not a threshold body")
        i += 42
    rest = body[i:]
    if len(rest) == 2 and 0x51 <= rest[0] <= 0x60 and rest[1] == RS.OP_NUMEQUAL:
        k = rest[0] - 0x50
    elif len(rest) == 3 and rest[0] == 0x01 and 17 <= rest[1] <= 20 and rest[2] == RS.OP_NUMEQUAL:
        k = rest[1]
    else:
        raise AdapterError("not a threshold body")
    if not 2 <= len(keys) <= 20 or not 1 <= k <= len(keys) or len(set(keys)) != len(keys):
        raise AdapterError("not a ZIP 48 threshold body (2 to 20 distinct keys, 1 <= k <= n)")
    return keys, k


# ---------------------------------------------------------------- Signer

def check_input_for_signer(inp, network, fp, account, seed, policy):
    """ZIP 48: sign only if the key-origin map has an entry with this seed's fingerprint; the key derived at that
    origin equals that entry's key; the body is a threshold body (sorted keys) that contains it and commits to the
    coin; and, when the signer holds the policy, the body is the policy's body at that index.
    Returns (public key, origin) or None when this seed has no key in the input."""
    body, com = bytes.fromhex(inp["body"]), bytes.fromhex(inp["commitment"])
    mine = [(bytes.fromhex(pk), o) for pk, o in inp["key_origins"].items() if o["seed_fingerprint"] == fp.hex()]
    mine = [(pk, o) for pk, o in mine if o["account"] == account]
    if not mine:
        return None
    if len(mine) > 1:
        raise AdapterError("two key origins of this seed in one input")
    pk, o = mine[0]
    if Z.zip48_key(seed, network, account, o["index"], o["mode"]).public != pk:
        raise AdapterError("the key at this origin is not the key this seed derives: refuse")
    keys, k = parse_threshold_body(body)
    if not RS.is_zip48_sorted(keys):
        raise AdapterError("the body's keys are not sorted (ZIP 48): refuse")
    if pk not in keys:
        raise AdapterError("the body does not contain this signer's key: refuse")
    if RS.commitment(body) != com:
        raise AdapterError("the body does not match the coin's commitment: refuse")
    if policy is not None:
        if o["index"] >= P.defined_indices(policy):
            raise AdapterError("the policy defines no address at index %d: refuse" % o["index"])
        if P.addresses(policy)[o["index"]]["body"] != body:
            raise AdapterError("this is not the policy's body at index %d (another policy, or a cosigner's key was "
                               "changed): refuse" % o["index"])
    return pk, o


def sign(req, seed, account, policy=None, budget_sign=None):
    """Returns a copy of the request with this signer's signatures added. budget_sign(key, digest) may wrap signing in
    a budget guard; by default the key signs directly. The signer also records the digest it signed under 'seen'."""
    out = copy.deepcopy(req)
    fp = Z.seed_fingerprint(seed)
    signed = 0
    for inp in out["inputs"]:
        found = check_input_for_signer(inp, out["network"], fp, account, seed, policy)
        if not found:
            continue
        pk, o = found
        key = Z.zip48_key(seed, out["network"], account, o["index"], o["mode"])
        digest = bytes.fromhex(inp["digest"])
        sig = budget_sign(key, digest) if budget_sign else key.sign(digest, RS.CONTEXT)
        old = inp["partial_signatures"].get(pk.hex())
        if old and old != sig.hex():
            raise AdapterError("this input already holds a different signature for this key")
        inp["partial_signatures"][pk.hex()] = sig.hex()
        inp["seen"][pk.hex()] = inp["digest"]
        signed += 1
    if not signed:
        raise AdapterError("this seed has no key in any input")
    return out


def summary_for_signer(req):
    """What a signer without the policy shows: k and n of each body (ZIP 48 SHOULD)."""
    return [{"input": i, "k": parse_threshold_body(bytes.fromhex(x["body"]))[1],
             "n": len(parse_threshold_body(bytes.fromhex(x["body"]))[0])} for i, x in enumerate(req["inputs"])]


# ---------------------------------------------------------------- Combiner

def combine(reqs):
    """Merge the per-key signature maps of several copies of one request. ZIP 48: refuse two different signatures
    for one key. The inputs must otherwise be identical."""
    base = copy.deepcopy(reqs[0])
    strip = lambda r: [{k: v for k, v in x.items() if k not in ("partial_signatures", "seen")} for x in r["inputs"]]
    for r in reqs[1:]:
        if r["network"] != base["network"] or strip(r) != strip(base):
            raise AdapterError("these copies are not of the same transaction: refuse to combine")
        for a, b in zip(base["inputs"], r["inputs"]):
            for pk, sig in b["partial_signatures"].items():
                if a["partial_signatures"].get(pk, sig) != sig:
                    raise AdapterError("two different signatures for one key: refuse to combine")
                a["partial_signatures"][pk] = sig
                if pk in b.get("seen", {}):
                    a["seen"][pk] = b["seen"][pk]
    return base


# ---------------------------------------------------------------- status and Spend Finalizer

def classify(inp, pk_hex):
    keys, _ = parse_threshold_body(bytes.fromhex(inp["body"]))
    if bytes.fromhex(pk_hex) not in keys:
        return "UNKNOWN_KEY"
    try:
        if B.verify(bytes.fromhex(pk_hex), bytes.fromhex(inp["digest"]), RS.CONTEXT,
                    bytes.fromhex(inp["partial_signatures"][pk_hex])):
            return "OK"
    except ValueError:
        pass
    seen = inp.get("seen", {}).get(pk_hex)
    if seen is None:
        return "UNCHECKED"
    return "DAMAGED" if seen == inp["digest"] else "OTHER_PAYMENT"


def status(req):
    out = []
    for i, inp in enumerate(req["inputs"]):
        keys, k = parse_threshold_body(bytes.fromhex(inp["body"]))
        kinds = {pk: classify(inp, pk) for pk in inp["partial_signatures"]}
        out.append({"input": i, "k": k, "n": len(keys), "valid": sorted(p for p, c in kinds.items() if c == "OK"),
                    "problems": {p: c for p, c in kinds.items() if c != "OK"}})
    return out


def finalize(req, rule="triage"):
    """Returns (input scripts, findings). ZIP 48: exactly k signatures in body order, empty items for the others.
    strict: any bad signature stops; resilient: skip bad ones; triage: skip damaged ones, stop when a signer signed
    another digest or a key is not in the body."""
    if rule not in RULES:
        raise AdapterError("unknown rule")
    scripts, findings = [], []
    for i, inp in enumerate(req["inputs"]):
        body = bytes.fromhex(inp["body"])
        keys, k = parse_threshold_body(body)
        good = {}
        for pk in inp["partial_signatures"]:
            kind = classify(inp, pk)
            if kind == "OK":
                good[bytes.fromhex(pk)] = bytes.fromhex(inp["partial_signatures"][pk])
            else:
                findings.append({"input": i, "key": pk, "kind": kind})
        bad = [f for f in findings if f["input"] == i]
        if bad and rule == "strict":
            raise AdapterError("strict rule: input %d holds a signature that does not verify" % i)
        if rule == "triage" and any(f["kind"] in ("OTHER_PAYMENT", "UNKNOWN_KEY") for f in bad):
            raise AdapterError("triage rule: STOP. In input %d a signer signed another payment, or a key is not in "
                               "the body" % i)
        chosen = [pk for pk in keys if pk in good][:k]          # the first k signers in body order
        if len(chosen) < k:
            raise AdapterError("input %d: %d of %d valid signatures" % (i, len(chosen), k))
        sigs = {keys.index(pk): good[pk] for pk in chosen}
        script = RS.input_script(sigs, keys, body)
        if not RS.evaluate(script, bytes.fromhex(inp["commitment"]), bytes.fromhex(inp["digest"])):
            raise AdapterError("input %d: our own ZIP 273 check refuses the script" % i)
        scripts.append(script)
    return scripts, findings
