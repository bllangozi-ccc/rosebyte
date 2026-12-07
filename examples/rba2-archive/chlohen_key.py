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
    out = []
    for x in range(1, total + 1):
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
