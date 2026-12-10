#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""ChloHen keys for RBA2: a key hidden as the start of a secret curve, split into sections.

The key k is an X25519 private key; its public key Y = k*G is published. Recovering k from Y is
the elliptic-curve discrete-log problem (~2^128 work), so Y can be shared freely: anyone can seal
an archive TO it, nobody can open one without k.

k is split with Shamir secret sharing (byte by byte in GF(256)): it is f(0) of a random
polynomial; each section is a point (x, f(x)). Any `need` sections rebuild k; fewer reveal
nothing at all. A section can be locked with an answer (scrypt + AES-256-GCM), as in the
ChloHen challenge. Pieces only fit when genuine: after rebuilding, the derived public key must
equal Y, so a forged, altered or mismatched section is detected and refused.

Files:
  key.public.json         {format, key, public, need, total, created}     - share freely
  section-<x>.json        {format, key, public, x, need, total, locked, y | salt+nonce+ct, hint}
"""
import hashlib, json, os, secrets, time
from pathlib import Path

PUBLIC_FMT, SECTION_FMT = "chlohen-public-1", "chlohen-section-1"
LOCK_SCRYPT = dict(n=2 ** 15, r=8, p=1, dklen=32, maxmem=1 << 26)


class KeyError_(ValueError):
    pass


# ---------------------------------------------------------------- GF(256) Shamir (poly 0x11b, generator 3)
EXP, LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x; LOG[_x] = _i
    _x ^= (_x << 1) ^ (0x11b if _x & 0x80 else 0)
    _x &= 0xff
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


def gmul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def gdiv(a, b):
    if b == 0:
        raise ZeroDivisionError
    return 0 if a == 0 else EXP[(LOG[a] - LOG[b]) % 255]


def split(secret, total, need):
    if not 1 <= need <= total <= 255:
        raise KeyError_("need 1 <= need <= sections <= 255")
    coeffs = [[s] + [secrets.randbelow(256) for _ in range(need - 1)] for s in secret]
    return eval_shares(coeffs, range(1, total + 1))


def eval_shares(coeffs, xs):
    """coeffs[b] = [k_b, a1, ..., a_{K-1}] for byte b; returns [(x, y)] for each x (1..255)."""
    out = []
    for x in xs:
        if not 1 <= x <= 255:
            raise KeyError_("x must be 1..255")
        y = bytearray()
        for c in coeffs:
            acc = 0
            for a in reversed(c):
                acc = gmul(acc, x) ^ a
            y.append(acc)
        out.append((x, bytes(y)))
    return out


def combine(points):
    xs = [x for x, _ in points]
    if len(set(xs)) != len(xs) or 0 in xs:
        raise KeyError_("duplicate or invalid section numbers")
    n = len(points[0][1])
    out = bytearray(n)
    for i, (xi, yi) in enumerate(points):
        li = 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                li = gmul(li, gdiv(xj, xj ^ xi))
        for b in range(n):
            out[b] ^= gmul(yi[b], li)
    return bytes(out)


# ---------------------------------------------------------------- curve
def _x25519():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    return X25519PrivateKey, X25519PublicKey


def public_of(k):
    from cryptography.hazmat.primitives import serialization
    Priv, _ = _x25519()
    return Priv.from_private_bytes(k).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(Y):
    return hashlib.sha256(b"chlohen-key-1|" + Y).hexdigest()[:16]


# ---------------------------------------------------------------- section locks
def _aad(sec):
    return ("%s|%s|%d|%d|%d" % (SECTION_FMT, sec["key"], sec["x"], sec["need"], sec["total"])).encode()


def _lock(sec, y, answer):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hashlib.scrypt(answer.encode("utf-8"), salt=salt, **LOCK_SCRYPT)
    sec.update(locked=True, salt=salt.hex(), nonce=nonce.hex(), ct=AESGCM(key).encrypt(nonce, y, _aad(sec)).hex())


def unlock(sec, answer=None):
    """Returns the section's y bytes; needs the answer when the section is locked."""
    if sec.get("format") != SECTION_FMT:
        raise KeyError_("not a ChloHen key section")
    if not sec.get("locked"):
        return bytes.fromhex(sec["y"])
    if answer is None:
        raise KeyError_("section %d is locked: its answer is needed" % sec["x"])
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = hashlib.scrypt(answer.encode("utf-8"), salt=bytes.fromhex(sec["salt"]), **LOCK_SCRYPT)
    try:
        return AESGCM(key).decrypt(bytes.fromhex(sec["nonce"]), bytes.fromhex(sec["ct"]), _aad(sec))
    except Exception:
        raise KeyError_("wrong answer for section %d (or the section was altered)" % sec["x"])


# ---------------------------------------------------------------- make / rebuild
def new_key(total, need, answers=None, hints=None, _fixed_k=None):
    """Make a key and its sections. answers: {x: answer} for sections to lock. k is never returned."""
    k = _fixed_k or os.urandom(32)
    Y = public_of(k); fp = fingerprint(Y)
    pub = {"format": PUBLIC_FMT, "key": fp, "public": Y.hex(), "need": need, "total": total, "created": int(time.time())}
    sections = []
    for x, y in split(k, total, need):
        sec = {"format": SECTION_FMT, "key": fp, "public": Y.hex(), "x": x, "need": need, "total": total}
        if answers and answers.get(x):
            _lock(sec, y, answers[x])
            if hints and hints.get(x):
                sec["hint"] = hints[x]
        else:
            sec.update(locked=False, y=y.hex())
        sections.append(sec)
    return pub, sections


def rebuild(sections, answers=None):
    """Rebuild k from `need` sections. Refuses mixed keys, too few sections and anything not genuine."""
    if not sections:
        raise KeyError_("no key sections given")
    first = sections[0]
    for s in sections:
        if s.get("format") != SECTION_FMT:
            raise KeyError_("not a ChloHen key section")
        if (s["key"], s["public"], s["need"], s["total"]) != (first["key"], first["public"], first["need"], first["total"]):
            raise KeyError_("these sections belong to different keys")
    if fingerprint(bytes.fromhex(first["public"])) != first["key"]:
        raise KeyError_("section key fingerprint does not match its public key")
    if len({s["x"] for s in sections}) < first["need"]:
        raise KeyError_("this key needs %d different sections; %d given" % (first["need"], len({s['x'] for s in sections})))
    use = sorted({s["x"]: s for s in sections}.values(), key=lambda s: s["x"])[:first["need"]]
    k = combine([(s["x"], unlock(s, (answers or {}).get(s["x"]))) for s in use])
    if public_of(k) != bytes.fromhex(first["public"]):
        raise KeyError_("the sections do not fit: at least one is forged or altered")
    return k, bytes.fromhex(first["public"])


def load(path):
    return json.loads(Path(path).read_text())


def write_key(out_dir, pub, sections):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "key.public.json").write_text(json.dumps(pub, indent=1) + "\n")
    paths = []
    for s in sections:
        p = out / ("section-%d.json" % s["x"])
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # sections are secret
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(s, indent=1) + "\n")
        paths.append(str(p))
    return str(out / "key.public.json"), paths


# ================================================================ ChloHen-PQ (v2): quantum-safe keys
# The secret is a 32-byte X-Wing seed (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 (FIPS 203)
# and X25519 together, combined with SHA3-256. Opening anything sealed to the key needs BOTH to be
# broken. The seed is split with the same GF(256) Shamir curve; each share has a public commitment
# so a forged or altered share is pinpointed, and a leaked share can be matched to its x.
PQ_PUBLIC_FMT, PQ_SECTION_FMT, PQ_SEALED_FMT = "chlohen-pq-public-1", "chlohen-pq-section-1", "chlohen-pq-sealed-1"
PQ_ALG = "X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner), draft-connolly-cfrg-xwing-kem-11"
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")            # the 6-byte X-Wing label  \.//^\
XWING_PK, XWING_CT, MLKEM_PK, MLKEM_CT = 1216, 1120, 1184, 1088


def _xwing_expand(seed):
    if len(seed) != 32:
        raise KeyError_("an X-Wing seed is 32 bytes")
    e = hashlib.shake_256(seed).digest(96)
    return e[:64], e[64:]                                # ML-KEM-768 (d||z), X25519 private scalar


def _mlkem():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        return mlkem
    except ImportError:
        raise KeyError_('Quantum-safe keys need a newer cryptography library: pip install "cryptography>=47"')


def xwing_keypair(seed):
    """seed (32 bytes) -> (public key 1216 bytes, ML-KEM private key, X25519 private key)."""
    MLKEM768PrivateKey = _mlkem().MLKEM768PrivateKey
    Priv, _ = _x25519()
    dz, skx = _xwing_expand(seed)
    m = MLKEM768PrivateKey.from_seed_bytes(dz)
    x = Priv.from_private_bytes(skx)
    pk = m.public_key().public_bytes_raw() + public_of(skx)
    return pk, m, x


def xwing_public(seed):
    return xwing_keypair(seed)[0]


def _xwing_combine(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encaps(pk):
    """-> (ciphertext 1120 bytes, shared secret 32 bytes)."""
    MLKEM768PublicKey = _mlkem().MLKEM768PublicKey
    Priv, Pub = _x25519()
    if len(pk) != XWING_PK:
        raise KeyError_("an X-Wing public key is %d bytes" % XWING_PK)
    pk_m, pk_x = pk[:MLKEM_PK], pk[MLKEM_PK:]
    try:
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()   # includes the FIPS 203 key check
    except Exception:
        raise KeyError_("invalid ML-KEM-768 public key")
    e = Priv.generate()
    ct_x = public_of_key(e)
    ss_x = e.exchange(Pub.from_public_bytes(pk_x))
    return ct_m + ct_x, _xwing_combine(ss_m, ss_x, ct_x, pk_x)


def xwing_decaps(seed, ct):
    _, Pub = _x25519()
    if len(ct) != XWING_CT:
        raise KeyError_("an X-Wing ciphertext is %d bytes" % XWING_CT)
    pk, m, x = xwing_keypair(seed)
    ct_m, ct_x = ct[:MLKEM_CT], ct[MLKEM_CT:]
    ss_m = m.decapsulate(ct_m)                           # implicit rejection: a bad ct gives a useless secret
    try:
        ss_x = x.exchange(Pub.from_public_bytes(ct_x))
    except ValueError:                                   # all-zero X25519 output (low-order point): refuse
        raise KeyError_("invalid ciphertext")
    return _xwing_combine(ss_m, ss_x, ct_x, pk[MLKEM_PK:])


def public_of_key(priv):
    from cryptography.hazmat.primitives import serialization
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def pq_fingerprint(pk):
    return hashlib.sha256(b"chlohen-pq-key-1|" + pk).hexdigest()[:32]


def share_commitment(fp, x, y):
    return hashlib.sha256(b"chlohen-pq-share-1|" + fp.encode() + b"|" + bytes([x]) + b"|" + y).hexdigest()


def _pq_aad(sec):
    return ("%s|%s|%d|%d|%d|%s" % (PQ_SECTION_FMT, sec["key"], sec["x"], sec["need"], sec["total"],
                                   sec.get("holder") or "")).encode()


def new_pq_key(total, need, holders=None, answers=None, hints=None, _fixed_seed=None, _fixed_coeffs=None):
    """Make a ChloHen-PQ key. holders: {x: label} so a leaked share names its holder.
    answers: {x: answer} for sections to lock. The seed is never returned."""
    if not 2 <= need <= total <= 255:
        raise KeyError_("need 2 <= need <= sections <= 255")
    seed = _fixed_seed or os.urandom(32)
    pk = xwing_public(seed); fp = pq_fingerprint(pk)
    shares = eval_shares(_fixed_coeffs, range(1, total + 1)) if _fixed_coeffs else split(seed, total, need)
    pub = {"format": PQ_PUBLIC_FMT, "alg": PQ_ALG, "key": fp, "public": pk.hex(), "need": need, "total": total,
           "commitments": {str(x): share_commitment(fp, x, y) for x, y in shares}, "created": int(time.time())}
    sections = []
    for x, y in shares:
        sec = {"format": PQ_SECTION_FMT, "key": fp, "x": x, "need": need, "total": total}
        if holders and holders.get(x):
            sec["holder"] = holders[x]
        if answers and answers.get(x):
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            salt, nonce = os.urandom(16), os.urandom(12)
            k = hashlib.scrypt(answers[x].encode("utf-8"), salt=salt, **LOCK_SCRYPT)
            sec.update(locked=True, salt=salt.hex(), nonce=nonce.hex(), ct=AESGCM(k).encrypt(nonce, y, _pq_aad(sec)).hex())
            if hints and hints.get(x):
                sec["hint"] = hints[x]
        else:
            sec.update(locked=False, y=y.hex())
        sections.append(sec)
    return pub, sections


def unlock_pq(sec, answer=None):
    if sec.get("format") != PQ_SECTION_FMT:
        raise KeyError_("not a ChloHen-PQ key section")
    if not sec.get("locked"):
        return bytes.fromhex(sec["y"])
    if answer is None:
        raise KeyError_("section %d is locked: its answer is needed" % sec["x"])
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    k = hashlib.scrypt(answer.encode("utf-8"), salt=bytes.fromhex(sec["salt"]), **LOCK_SCRYPT)
    try:
        return AESGCM(k).decrypt(bytes.fromhex(sec["nonce"]), bytes.fromhex(sec["ct"]), _pq_aad(sec))
    except Exception:
        raise KeyError_("wrong answer for section %d (or the section was altered)" % sec["x"])


def check_pq_public(pub):
    if pub.get("format") != PQ_PUBLIC_FMT:
        raise KeyError_("not a ChloHen-PQ public key file")
    pk = bytes.fromhex(pub["public"])
    if len(pk) != XWING_PK or pq_fingerprint(pk) != pub["key"]:
        raise KeyError_("public key file is damaged: fingerprint does not match")
    return pk


def rebuild_pq(pub, sections, answers=None):
    """Rebuild the seed. Each share is checked against its public commitment first, so a forged or
    altered share is named; the rebuilt seed must then reproduce the published public key."""
    pk = check_pq_public(pub); fp = pub["key"]
    good = {}
    for s in sections:
        if s.get("format") != PQ_SECTION_FMT:
            raise KeyError_("not a ChloHen-PQ key section")
        if s["key"] != fp or (s["need"], s["total"]) != (pub["need"], pub["total"]):
            raise KeyError_("section %s belongs to a different key" % s.get("x"))
        y = unlock_pq(s, (answers or {}).get(s["x"]))
        want = pub["commitments"].get(str(s["x"]))
        if want is None or not hmac_eq(share_commitment(fp, s["x"], y), want):
            raise KeyError_("section %d is forged or altered: it does not match its public commitment" % s["x"])
        good[s["x"]] = y
    if len(good) < pub["need"]:
        raise KeyError_("this key needs %d different sections; %d given" % (pub["need"], len(good)))
    use = sorted(good.items())[:pub["need"]]
    seed = combine(use)
    if xwing_public(seed) != pk:
        raise KeyError_("the sections do not fit the public key")
    return seed, pk


def hmac_eq(a, b):
    import hmac as _h
    return _h.compare_digest(a, b)


def trace_share(pub, x, y):
    """Which section is this leaked share? Returns x (and the caller maps x to its holder register)."""
    want = pub["commitments"].get(str(x))
    return want is not None and hmac_eq(share_commitment(pub["key"], x, bytes(y)), want)


# ---------------------------------------------------------------- hybrid sealing of any small secret
def _seal_key(ss, ct, to_fp):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(ct).digest(),
                info=b"ChloHen-PQ seal v1|" + to_fp.encode()).derive(ss)


def _sealed_aad(env):
    return ("%s|%s|%s" % (PQ_SEALED_FMT, env["to"], env.get("label") or "")).encode()


def seal(pk, plaintext, label=None, _fixed=None):
    """Seal bytes to an X-Wing public key (a ChloHen-PQ key or a holder's own key)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pk = bytes(pk)
    ct, ss = _fixed["ct_ss"] if _fixed else xwing_encaps(pk)
    nonce = _fixed["nonce"] if _fixed else os.urandom(12)
    env = {"format": PQ_SEALED_FMT, "alg": "X-Wing + HKDF-SHA256 + AES-256-GCM", "to": pq_fingerprint(pk),
           "kem_ct": ct.hex(), "nonce": nonce.hex()}
    if label:
        env["label"] = label
    env["body"] = AESGCM(_seal_key(ss, ct, env["to"])).encrypt(nonce, bytes(plaintext), _sealed_aad(env)).hex()
    return env


def open_sealed(seed, env):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if env.get("format") != PQ_SEALED_FMT:
        raise KeyError_("not a ChloHen-PQ sealed file")
    if pq_fingerprint(xwing_public(seed)) != env["to"]:
        raise KeyError_("this was sealed to a different key (%s)" % env["to"])
    ct = bytes.fromhex(env["kem_ct"])
    try:
        return AESGCM(_seal_key(xwing_decaps(seed, ct), ct, env["to"])).decrypt(
            bytes.fromhex(env["nonce"]), bytes.fromhex(env["body"]), _sealed_aad(env))
    except KeyError_:
        raise
    except Exception:
        raise KeyError_("cannot open: wrong key, or the sealed file was altered")


def seal_section(sec, holder_pk):
    """Layer 2: seal one section to its holder's own X-Wing public key."""
    return seal(holder_pk, json.dumps(sec, sort_keys=True).encode(), label="section %d of %s" % (sec["x"], sec["key"]))


def open_section(holder_seed, env):
    sec = json.loads(open_sealed(holder_seed, env))
    if sec.get("format") != PQ_SECTION_FMT:
        raise KeyError_("sealed file does not hold a ChloHen-PQ section")
    return sec


def new_holder_key():
    """A holder's own X-Wing key: returns (seed, public key). The seed is the holder's secret."""
    seed = os.urandom(32)
    return seed, xwing_public(seed)
