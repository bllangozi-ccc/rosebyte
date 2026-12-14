#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ZIP 48 Revision 1 threshold-spend test vectors (draft for zcash/zcash-test-vectors#167).

  python3 zip_0048_pq.py [--out DIR] [--no-custody]

Writes, in the layouts zcash-test-vectors uses (zcash/zcash-test-vectors#165): DIR/json/zip_0048_pq.json (wire byte
order), DIR/zcash/zip_0048_pq.json (commitment and digest byte-reversed) and DIR/rust/zip_0048_pq.rs, plus
DIR/zip_0048_pq.full.json with every field, the signatures and the refused key sets.

Every case gives the keys in the order they were supplied, the keys in the order the body uses them (sorted
ascending as 40-byte strings, except in the unsorted case), the body, its ZIP 273 commitment, the 32-byte signature digest, which keys signed, the signatures under the
context "ZcashT", the input script, whether a ZIP 273 verifier accepts the spend (`valid`), and whether a
ZIP 48 signer would produce or approve it (`signer_accepts`). Bodies the ZIP 48 builder must refuse are listed
separately in `body_errors`.

Keys come from fixed (K, S) pairs, so the output is the same on every run. Signing and verifying use RBonsai,
our Bonsai written from the ZIP 274 text; the spend rules are our reading of ZIP 273 and ZIP 48.
Draft, not reviewed by the ZIP authors. Testnet only. Not audited. AiA (AI-assisted). Jack n Rose.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import bonsai_ref as B  # noqa: E402
import bonsai_sign as BS  # noqa: E402
import rozec_script as RS  # noqa: E402

DIGEST = bytes(range(32))                                   # same digest as the zcash/zips#1573 vectors
OTHER_DIGEST = hashlib.blake2b(b"ZIP 48 vectors: another digest", digest_size=32).digest()
MODES = {BS.REGULAR: "regular", BS.CUSTODY: "high-volume"}


def fixed_key(i, mode):
    tag = b"ZIP 48 test vectors|%s|%d" % (MODES[mode].encode(), i)
    K = hashlib.blake2b(tag + b"|K", digest_size=40).digest()
    S = hashlib.blake2b(tag + b"|S", digest_size=20).digest()
    return K, S


class Signers:
    """Fixed keys and their signatures, each computed once."""

    def __init__(self):
        self.keys, self.sigs = {}, {}

    def key(self, i, mode):
        if (i, mode) not in self.keys:
            K, S = fixed_key(i, mode)
            self.keys[(i, mode)] = (K, S, BS.Key(K, S, mode))
        return self.keys[(i, mode)]

    def sign(self, i, mode, digest):
        if (i, mode, digest) not in self.sigs:
            self.sigs[(i, mode, digest)] = self.key(i, mode)[2].sign(digest, RS.CONTEXT)
        return self.sigs[(i, mode, digest)]


def input_script(slots, body):
    """slots: one item per sorted key, b"" where that key did not sign. Arguments go in reverse key order."""
    return b"".join(RS.push(a) for a in reversed(slots)) + RS.push(body)


def case(sg, name, n, k, signers, mode=BS.REGULAR, *, valid, signer_accepts=True, note="",
         order=None, digest=DIGEST, sign_digest=None, tamper=None, spent_body=None):
    """signers: indices (into the sorted keys) whose signatures go in their own slots.
    order: the order the keys were supplied in (default: key 0..n-1 as generated).
    tamper(slots, sorted_keys) -> slots, for the negative cases."""
    gen = list(range(n))
    supplied = [gen[j] for j in order] if order else gen
    pks = {i: sg.key(i, mode)[2].public for i in gen}
    supplied_pks = [pks[i] for i in supplied]
    if signer_accepts:
        sorted_pks, body = RS.zip48_body(supplied_pks, k)
    else:                                                    # a body built from unsorted keys (not ZIP 48)
        if RS.is_zip48_sorted(supplied_pks):
            supplied_pks = supplied_pks[::-1]
        sorted_pks = supplied_pks
        body = b"".join(RS.push(pk) + bytes([RS.OP_CHECKPQSIG if j == 0 else RS.OP_CHECKPQSIGADD])
                        for j, pk in enumerate(sorted_pks)) + RS.zip48_push_k(k) + bytes([RS.OP_NUMEQUAL])
    by_pk = {pks[i]: i for i in gen}
    slots = [b""] * n
    for pos in signers:
        slots[pos] = sg.sign(by_pk[sorted_pks[pos]], mode, sign_digest or digest)
    if tamper:
        slots = tamper(slots, sorted_pks)
    script = input_script(slots, body)
    commit = RS.commitment(spent_body if spent_body is not None else body)
    got = RS.evaluate(script, commit, digest)
    assert got == valid, (name, got, valid)
    assert RS.is_zip48_sorted(sorted_pks) or not signer_accepts, name
    if valid and signer_accepts:
        assert len(script) == RS.threshold_input_script_len(n, k, len(body)), name
    return {
        "name": name, "note": note, "mode": MODES[mode], "n": n, "k": k,
        "keys_supplied": [pk.hex() for pk in supplied_pks],
        "keys_sorted": [pk.hex() for pk in sorted(supplied_pks)],
        "keys_in_body": [pk.hex() for pk in sorted_pks],
        "body": body.hex(), "body_len": len(body),
        "commitment": commit.hex(), "digest": digest.hex(), "context": RS.CONTEXT.decode(),
        "signer_slots": [pos for pos in range(n) if slots[pos]],
        "signatures": [s.hex() for s in slots],
        "input_script": script.hex(), "input_script_len": len(script),
        "input_script_sha256": hashlib.sha256(script).hexdigest(),
        "valid": valid, "signer_accepts": signer_accepts,
    }


def build(custody=True):
    sg = Signers()
    out = []
    add = out.append
    add(case(sg, "1-of-2, first key signs", 2, 1, [0], valid=True))
    add(case(sg, "2-of-2", 2, 2, [0, 1], valid=True))
    for pair in ([0, 1], [0, 2], [1, 2]):
        add(case(sg, "2-of-3, sorted keys %d and %d sign" % tuple(pair), 3, 2, pair, valid=True))
    add(case(sg, "2-of-3, keys supplied in reverse order (same body)", 3, 2, [0, 2], valid=True,
             order=[2, 1, 0], note="the body depends only on the set of keys"))
    add(case(sg, "3-of-5", 5, 3, [0, 2, 4], valid=True))
    add(case(sg, "16-of-16, largest k pushed as OP_16", 16, 16, list(range(16)), valid=True))
    add(case(sg, "17-of-20, k pushed as 01 11", 20, 17, list(range(17)), valid=True,
             note="k > 16 is pushed as the one-byte script number 0x11"))
    add(case(sg, "20-of-20, largest n and k (01 14, 5-byte CompactSize)", 20, 20, list(range(20)), valid=True,
             note="the largest ZIP 48 row: body pushed with OP_PUSHDATA2, k pushed as 01 14, input script over 65,535 bytes"))
    add(case(sg, "2-of-3, unsorted body", 3, 2, [0, 1], valid=True, signer_accepts=False, order=[2, 0, 1],
             note="consensus does not check the key order; a ZIP 48 signer refuses the body"))
    # negative cases, all on 2-of-3
    add(case(sg, "2-of-3, only one signature (k - 1)", 3, 2, [1], valid=False))
    add(case(sg, "2-of-3, three signatures (k + 1)", 3, 2, [0, 1, 2], valid=False,
             note="NUMEQUAL needs exactly k valid signatures"))

    def swap(slots, _):
        return [slots[1], slots[0], slots[2]]
    add(case(sg, "2-of-3, signatures in each other's slots", 3, 2, [0, 1], valid=False, tamper=swap))
    add(case(sg, "2-of-3, signatures over another digest", 3, 2, [0, 2], valid=False, sign_digest=OTHER_DIGEST))

    def truncate(slots, _):
        return [s[:-1] if s else s for s in slots]
    add(case(sg, "2-of-3, signatures one byte short", 3, 2, [0, 2], valid=False, tamper=truncate,
             note="a non-empty signature must be exactly 7,812 bytes"))
    other_body = RS.zip48_body([sg.key(i, BS.REGULAR)[2].public for i in (0, 1, 2)], 3)[1]
    add(case(sg, "2-of-3, body does not match the spent commitment", 3, 2, [0, 2], valid=False,
             spent_body=other_body, note="the spent output commits to the 3-of-3 body of the same keys"))
    if custody:
        add(case(sg, "2-of-3, high-volume keys", 3, 2, [0, 2], BS.CUSTODY, valid=True))
    return out, body_errors(sg)


def body_errors(sg):
    pk = [sg.key(i, BS.REGULAR)[2].public for i in range(21)]
    rows = []
    for name, keys, k in (("one key", pk[:1], 1), ("a repeated key", [pk[0], pk[1], pk[0]], 2),
                          ("21 keys", pk[:21], 2), ("k = 0", pk[:3], 0), ("k > n", pk[:3], 4)):
        try:
            RS.zip48_body(keys, k)
            raise AssertionError("ZIP 48 builder accepted " + name)
        except ValueError:
            rows.append({"name": name, "keys": [x.hex() for x in keys], "k": k})
    return rows


SOURCE = "From https://github.com/bllangozi-ccc/rosebyte/blob/chlohen-zcash-kit/examples/chlohen-zcash-kit/zip_0048_pq.py"
FIELDS = ["name", "n", "k", "keys_supplied", "keys_in_body", "body", "commitment", "digest", "context",
          "signer_slots", "input_script", "valid", "signer_accepts"]
REVERSED = ("commitment", "digest")      # the Bitcoin-flavoured (zcash/) files reverse these, as zcash-test-vectors#165 does


def rows(cases, flavour):
    out = []
    for c in cases:
        r = dict(c, name=c["name"] + ("" if c["mode"] == "regular" else " [high-volume]"),
                 context=RS.CONTEXT.hex())
        if flavour == "zcash":
            for f in REVERSED:
                r[f] = bytes.fromhex(r[f])[::-1].hex()
        out.append([r[f] for f in FIELDS])
    return out


def write(out_dir, cases, errors):
    """Same layouts as zcash-test-vectors: json/ (wire order), zcash/ (commitment and digest reversed), rust/;
    plus zip_0048_pq.full.json with every field, the signatures and the refused key sets."""
    meta = {"title": "ZIP 48 Revision 1 threshold spends (draft vectors)",
            "zips": ["ZIP 48 Revision 1 (zcash/zips#1542)", "ZIP 273", "ZIP 274"],
            "context": "ZcashT", "commitment": "BLAKE2b-256, personalization ZcashIP273Script",
            "keys": "fixed (K, S) from BLAKE2b of 'ZIP 48 test vectors|<mode>|<i>' with |K (40 bytes) and |S (20 bytes)",
            "generator": "zip_0048_pq.py (RBonsai). Draft, not reviewed by the ZIP authors. AiA (AI-assisted)."}
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "zip_0048_pq.full.json"), "w") as f:
        json.dump({"meta": meta, "cases": cases, "body_errors": errors}, f, indent=1)
        f.write("\n")
    for flavour in ("json", "zcash"):
        os.makedirs(os.path.join(out_dir, flavour), exist_ok=True)
        lines = [[SOURCE], [", ".join(FIELDS)]] + rows(cases, flavour)
        with open(os.path.join(out_dir, flavour, "zip_0048_pq.json"), "w") as f:
            f.write("[\n" + ",\n".join("    " + json.dumps(r) for r in lines) + "\n]\n")
    os.makedirs(os.path.join(out_dir, "rust"), exist_ok=True)
    with open(os.path.join(out_dir, "rust", "zip_0048_pq.rs"), "w") as f:
        f.write(rust(cases))


def _bytes(b, indent):
    pad = " " * indent
    chunks = [", ".join("0x%02x" % x for x in b[i:i + 14]) + "," for i in range(0, len(b), 14)]
    return "\n".join(pad + c for c in chunks)


def rust(cases):
    types = [("name", "&'static str"), ("n", "usize"), ("k", "usize"), ("keys_supplied", "&'static [[u8; 40]]"),
             ("keys_in_body", "&'static [[u8; 40]]"), ("body", "&'static [u8]"), ("commitment", "[u8; 32]"),
             ("digest", "[u8; 32]"), ("context", "&'static [u8]"), ("signer_slots", "&'static [usize]"),
             ("input_script", "&'static [u8]"), ("valid", "bool"), ("signer_accepts", "bool")]
    out = ["// " + SOURCE, "", "pub(crate) struct TestVector {"]
    out += ["    pub(crate) %s: %s," % t for t in types] + ["}", "", "pub(crate) const TEST_VECTORS: &[TestVector] = &["]
    for c, r in zip(cases, rows(cases, "json")):
        v = dict(zip(FIELDS, r))
        out.append("    TestVector {")
        for f, t in types:
            x = v[f]
            if t == "&'static str":
                out.append("        %s: %s," % (f, json.dumps(x)))
            elif t in ("usize", "bool"):
                out.append("        %s: %s," % (f, str(x).lower()))
            elif f == "signer_slots":
                out.append("        %s: &[%s]," % (f, ", ".join(map(str, x))))
            elif t == "&'static [[u8; 40]]":
                out.append("        %s: &[" % f)
                for pk in x:
                    out += ["            [", _bytes(bytes.fromhex(pk), 16), "            ],"]
                out.append("        ],")
            else:
                amp = "&" if t.startswith("&") else ""
                out += ["        %s: %s[" % (f, amp), _bytes(bytes.fromhex(x), 12), "        ],"]
        out.append("    },")
    return "\n".join(out + ["];", ""])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--no-custody", action="store_true", help="skip the high-volume keys (about a minute)")
    a = ap.parse_args()
    cases, errors = build(custody=not a.no_custody)
    # every signature in a valid case verifies on its own, and every slot holds the key's own signature
    for c in cases:
        if c["valid"]:
            for pos in c["signer_slots"]:
                assert B.verify(bytes.fromhex(c["keys_in_body"][pos]), bytes.fromhex(c["digest"]), RS.CONTEXT,
                                bytes.fromhex(c["signatures"][pos]), {})
    write(a.out, cases, errors)
    for c in cases:
        print("%-5s %-6s %6d bytes  %s" % ("valid" if c["valid"] else "fails",
                                           "" if c["signer_accepts"] else "refuse", c["input_script_len"], c["name"]))
    print("%d cases, %d refused bodies -> %s" % (len(cases), len(errors), a.out))


if __name__ == "__main__":
    main()
