# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors.
"""ChloHen-PQ Sign v1: quantum-safe signatures with split-key backup and K-of-N approval.

* Signing uses ML-DSA-65 (NIST FIPS 204), pure mode, empty context. The suite name travels with every
  key and signature so other schemes (SLH-DSA, FIPS 205; Bonsai, once final) can be added without changing
  the formats.
* A signing key is a 32-byte seed. Its backup is split K-of-N with the ChloHen GF(256) curve, with a public
  commitment per section, exactly like ChloHen-PQ sealing keys (see chlohen_key.py and CHLOHEN-PQ.md).
* A signature signs a STATEMENT: what is signed (SHA-256 of the content, a label, a time). K-of-N approval is
  a POLICY (who may sign, how many are needed) plus a BUNDLE of signatures on one statement.
Specification: CHLOHEN-PQ-SIGN.md. No new mathematics; every primitive is standard.
"""
import hashlib
import json
import os
import time

import chlohen_key as CK

SUITES = ("ml-dsa-65",)                       # reserved for later: slh-dsa-shake-128s, slh-dsa-shake-192s, bonsai
DOMAIN = b"CHLOHEN-PQ-SIG-v1\n"
PUB_FMT, SIG_FMT = "chlohen-pq-signkey-public-1", "chlohen-pq-signature-1"
POLICY_FMT, BUNDLE_FMT = "chlohen-pq-policy-1", "chlohen-pq-bundle-1"
SEC_FMT = CK.PQ_SECTION_FMT                    # sections are the same files as for sealing keys
MLDSA65_PK, MLDSA65_SIG = 1952, 3309


class SignError(ValueError):
    code = "invalid"


class LibraryMissing(SignError):
    """This computer cannot check ML-DSA at all: never a verdict on a signature (code no-mldsa)."""
    code = "no-mldsa"


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except ImportError:
        raise LibraryMissing('Quantum-safe signatures need a newer cryptography library: pip install "cryptography>=47"') from None


# ---------------------------------------------------------------- keys
def _check_suite(suite):
    if suite not in SUITES:
        raise SignError("unknown or unsupported signature suite %r (supported: %s)" % (suite, ", ".join(SUITES)))


def keypair(seed, suite="ml-dsa-65"):
    """seed (32 bytes) -> (private key object, public key bytes). FIPS 204 KeyGen from the seed xi."""
    _check_suite(suite)
    if len(seed) != 32:
        raise SignError("a signing seed is 32 bytes")
    sk = _mldsa().MLDSA65PrivateKey.from_seed_bytes(bytes(seed))
    return sk, sk.public_key().public_bytes_raw()


def fingerprint(pk, suite="ml-dsa-65"):
    return hashlib.sha256(b"chlohen-pq-signkey-1|" + suite.encode() + b"|" + bytes(pk)).hexdigest()[:32]


def new_sign_key(total=3, need=2, holders=None, suite="ml-dsa-65", _fixed_seed=None, _fixed_coeffs=None):
    """A signing key whose backup is split K-of-N. Returns (public file dict, [section dicts]).
    need may be 1 (every section alone is a full backup, for one person keeping several copies)."""
    _check_suite(suite)
    if not 1 <= need <= total <= 255:
        raise SignError("need 1 <= need <= sections <= 255")
    seed = _fixed_seed or os.urandom(32)
    _, pk = keypair(seed, suite)
    fp = fingerprint(pk, suite)
    shares = CK.eval_shares(_fixed_coeffs, range(1, total + 1)) if _fixed_coeffs else _split(seed, total, need)
    pub = {"format": PUB_FMT, "suite": suite, "key": fp, "public": pk.hex(), "need": need, "total": total,
           "commitments": {str(x): CK.share_commitment(fp, x, y) for x, y in shares}, "created": int(time.time())}
    secs = []
    for x, y in shares:
        s = {"format": SEC_FMT, "key": fp, "x": x, "need": need, "total": total}
        if holders and holders.get(x):
            s["holder"] = holders[x]
        s.update(locked=False, y=y.hex())
        secs.append(s)
    return pub, secs


def _split(seed, total, need):
    import secrets
    coeffs = [[b] + [secrets.randbelow(256) for _ in range(need - 1)] for b in seed]
    return CK.eval_shares(coeffs, range(1, total + 1))


def check_public(pub):
    if pub.get("format") != PUB_FMT:
        raise SignError("not a ChloHen-PQ signing key file")
    _check_suite(pub.get("suite"))
    pk = bytes.fromhex(pub["public"])
    if len(pk) != MLDSA65_PK or fingerprint(pk, pub["suite"]) != pub["key"]:
        raise SignError("signing key file is damaged: fingerprint does not match")
    return pk


def rebuild_seed(pub, sections, answers=None):
    """Rebuild the signing seed from K sections; every section is checked against its commitment first,
    and the rebuilt seed must reproduce the published public key."""
    pk = check_public(pub)
    good = {}
    for s in sections:
        if s.get("format") != SEC_FMT or s.get("key") != pub["key"] or (s.get("need"), s.get("total")) != (pub["need"], pub["total"]):
            raise SignError("section %s does not belong to this signing key" % s.get("x"))
        y = CK.unlock_pq(s, (answers or {}).get(s["x"]))
        want = pub["commitments"].get(str(s["x"]))
        if want is None or not CK.hmac_eq(CK.share_commitment(pub["key"], s["x"], y), want):
            raise SignError("section %d is forged or altered: it does not match its public commitment" % s["x"])
        good[s["x"]] = y
    if len(good) < pub["need"]:
        raise SignError("this key needs %d different sections; %d given" % (pub["need"], len(good)))
    seed = CK.combine(sorted(good.items())[:pub["need"]]) if pub["need"] > 1 else sorted(good.items())[0][1]
    if keypair(seed, pub["suite"])[1] != pk:
        raise SignError("the sections do not fit the signing key")
    return seed


# ---------------------------------------------------------------- statements and signatures
def statement(content=None, sha256=None, label="", purpose="sign", when=None):
    """What is being signed. Give the content bytes, or its SHA-256 hex."""
    if sha256 is None:
        if content is None:
            raise SignError("give content or sha256")
        sha256 = hashlib.sha256(bytes(content)).hexdigest()
    if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        raise SignError("sha256 must be 64 lower-case hex characters")
    if not isinstance(label, str) or len(label) > 300 or not isinstance(purpose, str) or not 1 <= len(purpose) <= 40:
        raise SignError("label up to 300 characters, purpose 1 to 40")
    return {"v": 1, "sha256": sha256, "label": label, "purpose": purpose, "time": int(when if when is not None else time.time())}


def _msg(st, suite, signer):
    return DOMAIN + canon({"statement": st, "suite": suite, "signer": signer})


def sign(seed, st, suite="ml-dsa-65"):
    sk, pk = keypair(seed, suite)
    fp = fingerprint(pk, suite)
    return {"format": SIG_FMT, "suite": suite, "signer": fp, "public": pk.hex(), "statement": st,
            "sig": sk.sign(_msg(st, suite, fp)).hex()}


def verify(sig, trusted=None, content=None):
    """Check one signature. trusted: a signing-key public file, a fingerprint, or a set of fingerprints
    the caller already trusts (without it the signature only proves "whoever holds this key signed").
    content: if given, must match the statement's SHA-256. Returns the statement; raises SignError."""
    if not isinstance(sig, dict) or sig.get("format") != SIG_FMT:
        raise SignError("not a ChloHen-PQ signature")
    _check_suite(sig.get("suite"))
    try:
        pk, raw = bytes.fromhex(sig["public"]), bytes.fromhex(sig["sig"])
    except (KeyError, ValueError, TypeError):
        raise SignError("damaged signature file")
    if len(pk) != MLDSA65_PK or len(raw) != MLDSA65_SIG:
        raise SignError("damaged signature file (wrong lengths)")
    fp = fingerprint(pk, sig["suite"])
    if fp != sig.get("signer"):
        raise SignError("the signer fingerprint does not match the public key in the signature")
    if trusted is not None:
        want = {trusted["key"]} if isinstance(trusted, dict) else ({trusted} if isinstance(trusted, str) else set(trusted))
        if isinstance(trusted, dict):
            check_public(trusted)
        if fp not in want:
            raise SignError("signed by key %s, which is not the trusted key" % fp)
    st = sig.get("statement")
    if not isinstance(st, dict) or st.get("v") != 1:
        raise SignError("damaged statement")
    statement(sha256=st.get("sha256"), label=st.get("label", ""), purpose=st.get("purpose", ""), when=st.get("time"))
    mldsa = _mldsa()   # outside the try: a missing library must not read as a forged signature
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(raw, _msg(st, sig["suite"], fp))
    except Exception:
        raise SignError("INVALID signature: the content or the statement was changed, or the signature is forged")
    if content is not None and hashlib.sha256(bytes(content)).hexdigest() != st["sha256"]:
        raise SignError("the signature is genuine but it is for DIFFERENT content (SHA-256 does not match)")
    return st


# ---------------------------------------------------------------- K-of-N approval
def new_policy(name, need, signers):
    """signers: list of signing-key public files (or dicts with key/public/suite/holder)."""
    if not 1 <= need <= len(signers) <= 64:
        raise SignError("need 1 <= need <= number of signers <= 64")
    out = []
    for s in signers:
        pk = check_public(s) if s.get("format") == PUB_FMT else bytes.fromhex(s["public"])
        fp = fingerprint(pk, s["suite"])
        if any(o["key"] == fp for o in out):
            raise SignError("the same key is listed twice")
        out.append({"key": fp, "suite": s["suite"], "public": pk.hex(), **({"holder": s["holder"]} if s.get("holder") else {})})
    body = {"format": POLICY_FMT, "name": str(name)[:120], "need": need, "signers": sorted(out, key=lambda o: o["key"])}
    body["id"] = hashlib.sha256(canon(body)).hexdigest()[:32]
    return body


def check_policy(policy):
    if policy.get("format") != POLICY_FMT:
        raise SignError("not a ChloHen-PQ policy")
    body = {k: v for k, v in policy.items() if k != "id"}
    if hashlib.sha256(canon(body)).hexdigest()[:32] != policy.get("id"):
        raise SignError("the policy was altered (its id does not match)")
    for s in policy["signers"]:
        if fingerprint(bytes.fromhex(s["public"]), s["suite"]) != s["key"]:
            raise SignError("the policy lists a key whose fingerprint does not match")
    if not 1 <= policy["need"] <= len(policy["signers"]):
        raise SignError("the policy's threshold is impossible")
    return policy


def bundle(policy, sigs):
    check_policy(policy)
    return {"format": BUNDLE_FMT, "policy": policy["id"], "statement": sigs[0]["statement"] if sigs else None, "signatures": list(sigs)}


def verify_bundle(b, policy, content=None):
    """Valid when at least `need` DIFFERENT signers listed in the policy signed the SAME statement.
    Returns {'statement', 'signed_by': [fp], 'need'}; raises SignError otherwise."""
    check_policy(policy)
    if b.get("format") != BUNDLE_FMT or b.get("policy") != policy["id"]:
        raise SignError("this bundle is for a different policy")
    allowed = {s["key"]: s for s in policy["signers"]}
    st, ok = b.get("statement"), []
    for s in b.get("signatures") or []:
        if s.get("statement") != st:
            raise SignError("the signatures in this bundle do not all sign the same statement "
                            "(later approvers sign with: rba2 sign FILE --cosign FIRST.sig)")
        if s.get("signer") not in allowed:
            continue                                       # not in the policy: ignored, never counted
        if s.get("public") != allowed[s["signer"]]["public"]:
            raise SignError("a signature claims a policy key but carries a different public key")
        verify(s, trusted=s["signer"], content=content)
        if s["signer"] not in ok:
            ok.append(s["signer"])
    if len(ok) < policy["need"]:
        raise SignError("only %d of the %d required signers approved" % (len(ok), policy["need"]))
    return {"statement": st, "signed_by": ok, "need": policy["need"]}
