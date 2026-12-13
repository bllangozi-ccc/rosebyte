#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the Jack n Rose Thorn log (formerly Shield) yourself; trust nothing the server says.

  python3 thorn_verify.py check LICENCE-ID       is this licence revoked? (proof checked)
  python3 thorn_verify.py audit                  download every entry, rebuild the tree, check the signed head
  python3 thorn_verify.py watch STATE.json       remember the last head; prove the log only grew since

Needs Python 3.9+ and cryptography >= 47 (for ML-DSA): pip install "cryptography>=47".
Pin the key: compare the key_id printed here with the one published at https://jacknrose.co.uk/thorn.
"""
import hashlib, json, sys, urllib.request
from pathlib import Path

BASE = "https://jacknrose.co.uk/api/shield/v1"
# The API address, log id and signing domain keep their original "shield" names: they are part of what is
# signed, so changing them would break every existing proof and pinned key.
LOG_ID, STH_DOMAIN = "jnr-shield-licences-1", b"JNR-SHIELD-STH-v1\n"


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.load(r)


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def licence_fp(lic):
    return hashlib.sha256(b"jnr-licence-1|" + lic.strip().encode()).hexdigest()[:32]


leaf_hash = lambda b: hashlib.sha256(b"\x00" + b).digest()
node_hash = lambda l, r: hashlib.sha256(b"\x01" + l + r).digest()


def mth(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def verify_inclusion(index, size, leaf, path, root):
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1; sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first, second, path, root1, root2):
    if first == second:
        return not path and root1 == root2
    if first == 0 or first > second or not path:
        return False
    if first & (first - 1) == 0:
        path = [root1] + list(path)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr); sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1; sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1; sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


def check_sth(signed, keys):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        raise SystemExit("Your cryptography library has no ML-DSA: pip install 'cryptography>=47'")
    if signed["sth"]["log"] != LOG_ID or signed["signatures"]["key_id"] != keys["key_id"]:
        raise SystemExit("FAIL: head is for a different log or key")
    msg = STH_DOMAIN + canon(signed["sth"]); s = signed["signatures"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["ed25519"])).verify(bytes.fromhex(s["ed25519"]), msg)
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(keys["ml_dsa_65"])).verify(bytes.fromhex(s["ml_dsa_65"]), msg)
    except Exception:
        raise SystemExit("FAIL: the signed tree head does not carry two valid signatures")
    return signed["sth"]


def main(argv):
    if len(argv) < 2 or argv[1] not in ("check", "audit", "watch"):
        print(__doc__); return 2
    keys = get("/keys"); print("Log key_id:", keys["key_id"], "(compare with jacknrose.co.uk/thorn)")
    if argv[1] == "check":
        r = get("/check?fp=" + licence_fp(argv[2]))
        sth = check_sth(r["sth"], keys)
        if r["status"] != "not-listed":
            e = r["entry"]
            if e["licence_fp"] != licence_fp(argv[2]) or not verify_inclusion(
                    e["seq"], sth["size"], leaf_hash(canon(e)), [bytes.fromhex(h) for h in r["path"]], bytes.fromhex(sth["root"])):
                raise SystemExit("FAIL: the entry is not proven to be in the signed log")
        print(json.dumps({"licence": argv[2], "status": r["status"], "category": (r.get("entry") or {}).get("category"),
                          "log_size": sth["size"], "proof": "verified (Ed25519 + ML-DSA-65 head, Merkle inclusion)"}, indent=1))
    elif argv[1] == "audit":
        signed = get("/sth"); sth = check_sth(signed, keys); leaves = []
        while len(leaves) < sth["size"]:
            for e in get("/entries?start=%d&end=%d" % (len(leaves), min(sth["size"] - 1, len(leaves) + 499)))["entries"]:
                if e["seq"] != len(leaves):
                    raise SystemExit("FAIL: entries out of order")
                leaves.append(leaf_hash(canon(e)))
        if mth(leaves).hex() != sth["root"]:
            raise SystemExit("FAIL: rebuilt root differs from the signed root")
        print("OK: %d entries rebuild the signed root" % sth["size"])
    else:
        state = Path(argv[2]); signed = get("/sth"); sth = check_sth(signed, keys)
        if state.exists():
            old = json.loads(state.read_text())
            if old["size"] > sth["size"]:
                raise SystemExit("FAIL: the log shrank")
            if old["size"] and old["size"] < sth["size"]:
                c = get("/consistency?first=%d&second=%d" % (old["size"], sth["size"]))
                if not verify_consistency(old["size"], sth["size"], [bytes.fromhex(h) for h in c["path"]],
                                          bytes.fromhex(old["root"]), bytes.fromhex(sth["root"])):
                    raise SystemExit("FAIL: the log was rewritten, not only appended")
            elif old["size"] == sth["size"] and old["root"] != sth["root"]:
                raise SystemExit("FAIL: same size, different root")
        state.write_text(json.dumps(sth))
        print("OK: log is append-only up to %d entries" % sth["size"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
