#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen policy code: one way for ZIP 48 Revision 1 cosigners to check that they hold the same policy.

ZIP 48 Revision 1 (zcash/zips#1542) specifies the fields of a key batch and of a PQ wallet policy, and says that
cosigners SHOULD confirm over a separate channel that they hold the same policy. Its open questions leave the byte
encoding of a batch, of a policy, and "a hash by which cosigners compare policies" unspecified. This module is our
proposal for those three, plus a short code that people can read to each other safely:

  encode_batch / decode_batch   a key batch as bytes (CHB1)
  encode_policy                 a policy as bytes (CHP1): every cosigner's whole key list, pending keys included
  policy_hash                   BLAKE2b-256 of the encoding, personalization "ChloHen_PolicyV1"
  fingerprint                   160 bits of the hash as 8 groups of 4 base32 characters, for screens and QR codes
  sas_commit / sas_code         a 9-digit code for people to compare by voice, made with commit-then-reveal
                                nonces so that no cosigner can grind its keys to make two policies share a code
  check_update                  ZIP 48's append-only rule for policy updates
  addresses                     the threshold body and commitment of every index the policy defines

Not part of ZIP 48: a proposal. Standard library only. Testnet only. Not audited. AiA (AI-assisted). Jack n Rose.
"""
import hashlib
import hmac
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import rozec_script as RS  # noqa: E402

PQ_SCRIPT_TYPE = 133273
MAX_COSIGNERS = 20
PK_BYTES = 40
COIN_TYPES = {"mainnet": 133, "testnet": 1, "regtest": 1}
BATCH_VERSION, POLICY_VERSION = 1, 1
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class PolicyError(ValueError):
    pass


# ---------------------------------------------------------------- bytes

def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_compact_size(b, i):
    if i >= len(b):
        raise PolicyError("truncated length")
    first = b[i]
    if first < 0xFD:
        return first, i + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if i + 1 + size > len(b):
        raise PolicyError("truncated length")
    n = int.from_bytes(b[i + 1:i + 1 + size], "little")
    if n < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[size]:
        raise PolicyError("length not minimally encoded")
    return n, i + 1 + size


def seed_fingerprint(seed):
    """ZIP 32 seed fingerprint: BLAKE2b-256 with personalization Zcash_HD_Seed_FP of the length byte and the seed."""
    if not 32 <= len(seed) <= 252:
        raise PolicyError("a ZIP 32 seed is 32 to 252 bytes")
    return hashlib.blake2b(bytes([len(seed)]) + seed, digest_size=32, person=b"Zcash_HD_Seed_FP").digest()


# ---------------------------------------------------------------- batches

def make_batch(network, seed_fp, account, mode, start, keys):
    b = {"network": network, "seed_fingerprint": seed_fp, "account": account, "script_type": PQ_SCRIPT_TYPE,
         "mode": mode, "start": start, "keys": list(keys)}
    check_batch(b)
    return b


def check_batch(b):
    if b["network"] not in COIN_TYPES:
        raise PolicyError("unknown network")
    if len(b["seed_fingerprint"]) != 32:
        raise PolicyError("a seed fingerprint is 32 bytes")
    if not 0 <= b["account"] < 2 ** 31:
        raise PolicyError("the account must be below 2^31")
    if b["script_type"] != PQ_SCRIPT_TYPE:
        raise PolicyError("the script type must be %d" % PQ_SCRIPT_TYPE)
    if b["mode"] not in (0, 1):
        raise PolicyError("the mode is 0 (regular) or 1 (high-volume)")
    if not b["keys"]:
        raise PolicyError("a batch holds at least one key")
    if any(len(k) != PK_BYTES for k in b["keys"]):
        raise PolicyError("a Bonsai public key is 40 bytes")
    if not 0 <= b["start"] or b["start"] + len(b["keys"]) - 1 >= 2 ** 31:
        raise PolicyError("the indices of a batch must be below 2^31")
    if len(set(b["keys"])) != len(b["keys"]):
        raise PolicyError("a key occurs twice in the batch")


def encode_batch(b):
    """CHB1: version, coin type, seed fingerprint, account, script type, mode, start, key count, keys."""
    check_batch(b)
    return (bytes([BATCH_VERSION]) + struct.pack("<I", COIN_TYPES[b["network"]]) + b["seed_fingerprint"]
            + struct.pack("<IIBI", b["account"], b["script_type"], b["mode"], b["start"])
            + compact_size(len(b["keys"])) + b"".join(b["keys"]))


def decode_batch(data, network):
    if len(data) < 50 or data[0] != BATCH_VERSION:
        raise PolicyError("not a version 1 batch")
    coin = struct.unpack_from("<I", data, 1)[0]
    if coin != COIN_TYPES[network]:
        raise PolicyError("the batch is for another network (coin type %d)" % coin)
    fp = data[5:37]
    account, script_type, mode, start = struct.unpack_from("<IIBI", data, 37)
    count, i = read_compact_size(data, 50)
    if len(data) != i + PK_BYTES * count:
        raise PolicyError("the batch length does not match its key count")
    keys = [data[i + PK_BYTES * j:i + PK_BYTES * (j + 1)] for j in range(count)]
    b = {"network": network, "seed_fingerprint": fp, "account": account, "script_type": script_type, "mode": mode,
         "start": start, "keys": keys}
    check_batch(b)
    return b


# ---------------------------------------------------------------- policies

def new_policy(network, k, first_batches):
    """first_batches: one batch per cosigner, in cosigner order, each starting at index 0."""
    p = {"network": network, "k": k, "cosigners": []}
    for b in first_batches:
        if b["network"] != network:
            raise PolicyError("a batch is for another network")
        if b["start"] != 0:
            raise PolicyError("a cosigner's first batch must start at index 0")
        p["cosigners"].append({"seed_fingerprint": b["seed_fingerprint"], "account": b["account"],
                               "script_type": b["script_type"], "mode": b["mode"], "keys": list(b["keys"])})
    check_policy(p)
    return p


def check_policy(p):
    n = len(p["cosigners"])
    if not 2 <= n <= MAX_COSIGNERS:
        raise PolicyError("a policy has 2 to %d cosigners" % MAX_COSIGNERS)
    if not 1 <= p["k"] <= n:
        raise PolicyError("the threshold must be 1 to n")
    seen = set()
    for c in p["cosigners"]:
        for key in c["keys"]:
            if key in seen:
                raise PolicyError("a public key occurs more than once in the policy")
            seen.add(key)
    origins = {(c["seed_fingerprint"], c["account"]) for c in p["cosigners"]}
    if len(origins) != n:
        raise PolicyError("two cosigners share a seed fingerprint and account")


def add_batch(p, position, b):
    """ZIP 48: a later batch must start right after the cosigner's last key; returns the updated policy."""
    c = p["cosigners"][position]
    for f in ("seed_fingerprint", "account", "script_type", "mode"):
        if b[f] != c[f]:
            raise PolicyError("the batch's %s differs from the cosigner's" % f.replace("_", " "))
    if b["network"] != p["network"]:
        raise PolicyError("the batch is for another network")
    if b["start"] != len(c["keys"]):
        raise PolicyError("the batch starts at %d; the next index of this cosigner is %d (gap or overlap)"
                          % (b["start"], len(c["keys"])))
    q = {"network": p["network"], "k": p["k"], "cosigners": [dict(x, keys=list(x["keys"])) for x in p["cosigners"]]}
    q["cosigners"][position]["keys"] += b["keys"]
    check_policy(q)
    return q


def check_update(old, new):
    """ZIP 48: an update only appends keys, and keeps the threshold, the cosigners and every accepted key."""
    if new["network"] != old["network"] or new["k"] != old["k"]:
        raise PolicyError("an update must keep the network and the threshold")
    if len(new["cosigners"]) != len(old["cosigners"]):
        raise PolicyError("an update must keep the number of cosigners")
    for a, b in zip(old["cosigners"], new["cosigners"]):
        for f in ("seed_fingerprint", "account", "script_type", "mode"):
            if a[f] != b[f]:
                raise PolicyError("an update must keep each cosigner's %s and order" % f.replace("_", " "))
        if b["keys"][:len(a["keys"])] != a["keys"]:
            raise PolicyError("an update must keep every accepted key at its index")
    check_policy(new)
    return True


def encode_policy(p):
    """CHP1: version, coin type, k, n, then per cosigner in order: seed fingerprint, account, script type, mode,
    key count and the whole key list from index 0, including keys of indices that define no address yet."""
    check_policy(p)
    out = bytes([POLICY_VERSION]) + struct.pack("<I", COIN_TYPES[p["network"]]) + bytes([p["k"], len(p["cosigners"])])
    for c in p["cosigners"]:
        out += (c["seed_fingerprint"] + struct.pack("<IIB", c["account"], c["script_type"], c["mode"])
                + compact_size(len(c["keys"])) + b"".join(c["keys"]))
    return out


def policy_hash(p):
    return hashlib.blake2b(encode_policy(p), digest_size=32, person=b"ChloHen_PolicyV1").digest()


def fingerprint(p):
    """160 bits of the policy hash, Crockford base32, 8 groups of 4. Not words, so it can't be mistaken for a seed."""
    v = int.from_bytes(policy_hash(p)[:20], "big")
    s = "".join(CROCKFORD[(v >> (5 * i)) & 31] for i in reversed(range(32)))
    return "-".join(s[i:i + 4] for i in range(0, 32, 4))


def defined_indices(p):
    return min(len(c["keys"]) for c in p["cosigners"])


def addresses(p):
    """For each index the policy defines: the threshold body and its ZIP 273 commitment."""
    out = []
    for i in range(defined_indices(p)):
        _, body = RS.zip48_body([c["keys"][i] for c in p["cosigners"]], p["k"])
        out.append({"index": i, "body": body, "commitment": RS.commitment(body)})
    return out


def summary(p):
    lens = [len(c["keys"]) for c in p["cosigners"]]
    return {"k": p["k"], "n": len(lens), "network": p["network"], "defined": defined_indices(p),
            "pending": sum(x - defined_indices(p) for x in lens), "fingerprint": fingerprint(p)}


# ---------------------------------------------------------------- short code (commit, then reveal)

def sas_nonce():
    return os.urandom(32)


def sas_commit(nonce, seed_fp, account):
    """Sent with the batch, before the cosigner has seen any other cosigner's nonce."""
    return hashlib.blake2b(nonce + seed_fp + struct.pack("<I", account), digest_size=32,
                           person=b"ChloHen_SASCommt").digest()


def sas_code(p, commitments, nonces):
    """9 digits from the policy hash and every cosigner's revealed nonce, in cosigner order. Each nonce must match the
    commitment that cosigner sent earlier. Nobody knows the others' nonces when the policy is fixed, so grinding keys
    for a matching code does not work: a cheat matches by luck with probability about 1 in 10^9 per run."""
    n = len(p["cosigners"])
    if len(commitments) != n or len(nonces) != n:
        raise PolicyError("one commitment and one nonce per cosigner")
    for c, com, nonce in zip(p["cosigners"], commitments, nonces):
        if len(nonce) != 32 or not hmac.compare_digest(sas_commit(nonce, c["seed_fingerprint"], c["account"]), com):
            raise PolicyError("a revealed nonce does not match its commitment: stop and start the setup again")
    h = hashlib.blake2b(policy_hash(p) + b"".join(commitments) + b"".join(nonces), digest_size=32,
                        person=b"ChloHen_SAS_Code").digest()
    v = int.from_bytes(h[:8], "big") % 10 ** 9
    s = "%09d" % v
    return "%s %s %s" % (s[:3], s[3:6], s[6:])


# ---------------------------------------------------------------- own-key check (ZIP 48 "PQ wallet policy")

def batch_from_seed(seed, network, account, start, count, mode=0):
    """The batch this cosigner exports: its ZIP 48 keys at indices start .. start + count - 1."""
    import zip48_keys as Z
    return make_batch(network, seed_fingerprint(seed), account, mode, start,
                      Z.zip48_public_keys(seed, network, account, start, count, mode))


def own_position(p, seed, account):
    fp = seed_fingerprint(seed)
    pos = [i for i, c in enumerate(p["cosigners"]) if c["seed_fingerprint"] == fp and c["account"] == account]
    if len(pos) != 1:
        raise PolicyError("this seed and account are not exactly one cosigner of the policy")
    return pos[0]


def verify_own_keys(p, seed, account, indices=None):
    """ZIP 48: before accepting a policy (or an update), a wallet derives its own key at every index that the policy
    defines (or newly defines) and checks it equals the key in its own list. Returns the indices checked."""
    import zip48_keys as Z
    pos = own_position(p, seed, account)
    c = p["cosigners"][pos]
    todo = list(range(defined_indices(p))) if indices is None else list(indices)
    for i in todo:
        if Z.zip48_key(seed, p["network"], account, i, c["mode"]).public != c["keys"][i]:
            raise PolicyError("index %d: the policy's key for this wallet is not the key it derives; "
                              "reject the policy and show no address" % i)
    return todo


def accept_update(old, new, seed, account):
    """ZIP 48: check the update, then the wallet's own key at every index the update defines for the first time."""
    check_update(old, new)
    return verify_own_keys(new, seed, account, range(defined_indices(old), defined_indices(new)))
