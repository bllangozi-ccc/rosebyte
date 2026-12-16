# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors.
"""ChloHen-PQ Sign (v1 and v2 statements): quantum-safe signatures with split-key backup and K-of-N approval.

* Signing uses ML-DSA-65 (NIST FIPS 204), pure mode, empty context. The suite name travels with every
  key and signature so other schemes (SLH-DSA, FIPS 205; Bonsai, once final) can be added without changing
  the formats.
* A signing key is a 32-byte seed. Its backup is split K-of-N with the ChloHen GF(256) curve, with a public
  commitment per section, exactly like ChloHen-PQ sealing keys (see chlohen_key.py and CHLOHEN-PQ.md).
* A signature signs a STATEMENT: what is signed (SHA-256 of the content, a label, a time). K-of-N approval is
  a POLICY (who may sign, how many are needed) plus a BUNDLE of signatures on one statement.
Specification: CHLOHEN-PQ-SIGN.md (v1) and CHLOHEN-PQ-SIGN-V2.md (v2, revision 2). No new mathematics.
"""
import hashlib
import json
import os
import time

import chlohen_key as CK

SUITES = ("ml-dsa-65",)                       # reserved for later: slh-dsa-shake-128s, slh-dsa-shake-192s, bonsai
DOMAIN = b"CHLOHEN-PQ-SIG-v1\n"                  # statement v1
DOMAIN2 = b"CHLOHEN-PQ-SIG-v2\n"                 # statement v2: never verifies as v1, or the reverse
CTX2 = b"chlohen-pq-sign/v2"                    # ML-DSA context for v2 (v1 uses the empty context)
PUB_FMT, SIG_FMT = "chlohen-pq-signkey-public-1", "chlohen-pq-signature-1"
POLICY_FMT, BUNDLE_FMT, BUNDLE2_FMT = "chlohen-pq-policy-1", "chlohen-pq-bundle-1", "chlohen-pq-bundle-2"
SEC_FMT = CK.PQ_SECTION_FMT                    # sections are the same files as for sealing keys
MLDSA65_PK, MLDSA65_SIG = 1952, 3309


class SignError(ValueError):
    """Every refusal carries a stable `code` (CHLOHEN-PQ-SIGN-V2.md section 11), so independent implementations
    can be checked against the same negative test vectors."""
    def __init__(self, msg, code="invalid"):
        super().__init__(msg)
        self.code = code


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except ImportError:
        # An error about this computer, never a verdict on a signature: its own code, raised before any check.
        raise SignError('Quantum-safe signatures need a newer cryptography library: pip install "cryptography>=47"',
                        "no-mldsa") from None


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


# ---------------------------------------------------------------- strict parsing (CHLOHEN-PQ-SIGN-V2.md section 2)
MAX_INT = 2 ** 53 - 1
_HEX = frozenset("0123456789abcdef")
_NETWORK_PREFIX = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class _NonCanonical(Exception):
    pass


def _strict_pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise _NonCanonical("duplicate key %r" % k)
        seen.add(k)
    return dict(pairs)


def _strict_int(lexeme):
    if lexeme.startswith("-"):
        raise _NonCanonical("negative number")
    return int(lexeme)


def _strict_float(lexeme):
    raise _NonCanonical("number %s is not a plain integer" % lexeme)


def _no_constant(name):
    raise ValueError("%s is not JSON" % name)


def _lone_surrogate(v):
    if isinstance(v, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, dict):
        return any(_lone_surrogate(k) or _lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(_lone_surrogate(x) for x in v)
    return False


MAX_DEPTH = 64


def _too_deep(text):
    """True if objects and arrays nest more than MAX_DEPTH levels (brackets inside strings do not count)."""
    depth, in_str, esc = 0, False, False
    for c in text:
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif c in "]}":
            depth -= 1
    return False


def parse_strict(data):
    """Parse one file exactly as section 2 says. bytes or str -> dict. Validity first (bad-json), then the
    rules that keep two parsers from reading different values (non-canonical)."""
    if isinstance(data, (bytes, bytearray)):
        if data[:3] == b"\xef\xbb\xbf":
            raise SignError("not JSON: a byte-order mark is not allowed", "bad-json")
        try:
            data = bytes(data).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise SignError("not JSON: the file is not UTF-8", "bad-json") from None
    if not isinstance(data, str):
        raise SignError("not JSON", "bad-json")
    if data.startswith("\ufeff"):
        raise SignError("not JSON: a byte-order mark is not allowed", "bad-json")
    if _too_deep(data):
        raise SignError("not JSON: nested more than %d levels deep" % MAX_DEPTH, "bad-json")
    try:
        plain = json.loads(data, parse_constant=_no_constant)
    except ValueError as e:
        raise SignError("not JSON: %s" % e, "bad-json") from None
    if not isinstance(plain, dict):
        raise SignError("not JSON object", "bad-json")
    try:
        value = json.loads(data, object_pairs_hook=_strict_pairs, parse_int=_strict_int, parse_float=_strict_float,
                           parse_constant=_no_constant)
    except _NonCanonical as e:
        raise SignError("non-canonical JSON: %s" % e, "non-canonical") from None
    if _lone_surrogate(value):
        raise SignError("non-canonical JSON: a lone surrogate", "non-canonical")
    return value


def _load(x):
    """Text or bytes go through the strict parser (step 0); an already-parsed object is taken as it is."""
    return parse_strict(x) if isinstance(x, (str, bytes, bytearray)) else x


# ---------------------------------------------------------------- field rules
SKEW = 300
MAX_LIFETIME = 30 * 86400
V1_KEYS = frozenset({"v", "sha256", "label", "purpose", "time"})
V2_KEYS = V1_KEYS | {"nonce", "policy", "network", "not_after", "anchor"}
SIG_KEYS = frozenset({"format", "suite", "signer", "public", "statement", "sig"})
POLICY_KEYS = frozenset({"format", "name", "need", "signers", "id"})
SIGNER_KEYS = frozenset({"key", "suite", "public"})
BUNDLE_KEYS = frozenset({"format", "policy", "statement", "signatures"})
MAX_ENTRIES = 256


def _hex(s, n):
    return isinstance(s, str) and len(s) == n and set(s) <= _HEX


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= MAX_INT


def _text(x, lo, hi):
    return isinstance(x, str) and lo <= len(x) <= hi           # Python str length = code points


def network_ok(n):
    if n == "none":
        return True
    if not isinstance(n, str) or ":" not in n:
        return False
    prefix, _, tail = n.partition(":")
    return (1 <= len(prefix) <= 16 and "a" <= prefix[0] <= "z" and set(prefix) <= _NETWORK_PREFIX
            and _hex(tail, 32))


def parse_duration(v):
    """'7d', '12h', '30m', '45s' or seconds -> seconds."""
    if _int(v):
        return v
    v = str(v).strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(v[-1:])
    return int(float(v[:-1]) * mult) if mult else int(v)


def policy_hash(policy):
    """Full 64-hex hash of a policy (section 5); its first 32 characters are the policy id."""
    return hashlib.sha256(canon({k: v for k, v in policy.items() if k != "id"})).hexdigest()


def statement(content=None, sha256=None, label="", purpose="sign", when=None, *, v=2, policy="", network="none",
              not_after=0, valid_for=None, anchor=None, nonce=None):
    """What is being signed. Give the content bytes, or its SHA-256. v2 (the default) also binds the policy
    (a policy dict, or its 64-hex hash; "" for a lone signature), the network id, an expiry (not_after, or
    valid_for such as '1h'), an optional anchor {height, hash, window} and a random nonce."""
    if sha256 is None:
        if content is None:
            raise SignError("give content or sha256", "bad-statement")
        sha256 = hashlib.sha256(bytes(content)).hexdigest()
    t = int(when if when is not None else time.time())
    if v == 1:
        return check_statement({"v": 1, "sha256": sha256, "label": label, "purpose": purpose, "time": t})
    if isinstance(policy, dict):
        policy = policy_hash(check_policy(policy))
    if valid_for is not None:
        not_after = t + parse_duration(valid_for)
    if isinstance(anchor, dict):
        anchor = {k: anchor.get(k) for k in ("height", "hash", "window")}
    return check_statement({"v": 2, "sha256": sha256, "label": label, "purpose": purpose, "time": t,
                            "nonce": nonce if nonce is not None else os.urandom(16).hex(), "policy": policy,
                            "network": network, "not_after": not_after, "anchor": anchor})


def check_statement(st, version=None):
    """Validate a statement exactly as section 3 says (v1: CHLOHEN-PQ-SIGN.md section 3). `version` forces 1 or 2.
    Raises SignError('bad-statement')."""
    def bad(why):
        raise SignError("bad statement: " + why, "bad-statement")
    if not isinstance(st, dict) or "v" not in st or not _int(st["v"]) or st["v"] not in (1, 2):
        bad("unknown version")
    if version is not None and st["v"] != version:
        bad("this must be a v%d statement" % version)
    if set(st) != (V1_KEYS if st["v"] == 1 else V2_KEYS):
        bad("missing or extra fields")
    if not _hex(st["sha256"], 64):
        bad("sha256 must be 64 lower-case hex")
    if not _text(st["label"], 0, 300):
        bad("label must be text of up to 300 characters")
    if not _text(st["purpose"], 1, 40):
        bad("purpose must be text of 1 to 40 characters")
    if not _int(st["time"]):
        bad("time must be an integer number of seconds")
    if st["v"] == 2:
        if not _hex(st["nonce"], 32):
            bad("nonce must be 32 lower-case hex")
        if not (st["policy"] == "" or _hex(st["policy"], 64)):
            bad("policy must be a 64-hex policy hash or empty")
        if not network_ok(st["network"]):
            bad("network must be a network id or none")
        if not _int(st["not_after"]):
            bad("not_after must be an integer")
        if st["not_after"] and st["not_after"] < st["time"]:
            bad("not_after is before time")
        a = st["anchor"]
        if a is not None:
            if (not isinstance(a, dict) or set(a) != {"height", "hash", "window"} or not _int(a["height"])
                    or not _hex(a["hash"], 64) or not _int(a["window"]) or not 1 <= a["window"] <= 100000):
                bad("anchor must be {height, hash, window 1..100000}")
    return st


def _msg(st, suite, signer):
    return (DOMAIN if st["v"] == 1 else DOMAIN2) + canon({"statement": st, "suite": suite, "signer": signer})


def _ctx(st):
    return b"" if st["v"] == 1 else CTX2


def sign(seed, st, suite="ml-dsa-65"):
    check_statement(st)
    sk, pk = keypair(seed, suite)
    fp = fingerprint(pk, suite)
    msg = _msg(st, suite, fp)
    raw = sk.sign(msg) if st["v"] == 1 else sk.sign(msg, CTX2)
    return {"format": SIG_FMT, "suite": suite, "signer": fp, "public": pk.hex(), "statement": st, "sig": raw.hex()}


# ---------------------------------------------------------------- the verifier's chain view
class FixtureChain:
    """A chain view over a recorded fixture (test-vectors/chlohen-pq/chain/*.json), with the tip set by the test.
    A height the fixture does not hold has no hash (None); nothing is invented."""
    def __init__(self, fixture, tip):
        if isinstance(fixture, (str, os.PathLike)):
            with open(fixture) as f:
                doc = json.load(f)
        else:
            doc = fixture
        self.network_id, self.blocks, self.tip = doc["network_id"], doc["blocks"], int(tip)

    def tip_height(self):
        return self.tip

    def hash_at(self, height):
        b = self.blocks.get(str(height)) if height <= self.tip else None
        return b["hash"] if b else None


class RpcChain:
    """A chain view over your own node's JSON-RPC (getblockcount, getblockhash)."""
    def __init__(self, url, auth=None, cookie=None):
        import base64
        self.url = url
        if cookie:
            with open(os.path.expanduser(cookie)) as f:
                cred = f.read().strip()
        else:
            cred = auth
        self.auth = ("Basic " + base64.b64encode(cred.encode()).decode()) if cred else None

    def _rpc(self, m, p):
        import urllib.request
        req = urllib.request.Request(self.url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
                                     headers={"Content-Type": "application/json", **({"Authorization": self.auth} if self.auth else {})})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                out = json.loads(r.read())
        except OSError as e:
            raise SignError("could not reach your node: %s" % e, "anchor-unchecked") from None
        return out

    def tip_height(self):
        out = self._rpc("getblockcount", [])
        if out.get("error"):
            raise SignError("your node answered an error: %s" % out["error"], "anchor-unchecked")
        return int(out["result"])

    def hash_at(self, height):
        out = self._rpc("getblockhash", [int(height)])
        return None if out.get("error") else out["result"]


# ---------------------------------------------------------------- shared checks
def _context(st, network, now, chain, t=lambda *a: None):
    """Steps 9 and 11 to 13 (network, time, expiry, anchor)."""
    t("9", "network %s" % st["network"])
    if st["network"] != (network or "none"):
        raise SignError("this statement is for network %r, not %r" % (st["network"], network or "none"), "wrong-network")
    _time_and_anchor(st, now, chain, t)


def _time_and_anchor(st, now, chain, t=lambda *a: None):
    now = int(now) if now is not None else int(time.time())
    t("11", "statement time %d not more than 300 s ahead of now (%d)" % (st["time"], now))
    if st["time"] > now + SKEW:
        raise SignError("this statement is dated in the future", "not-yet-valid")
    t("12", "not expired (not_after %d)" % st["not_after"])
    if st["not_after"] and now > st["not_after"]:
        raise SignError("this statement expired", "expired")
    a = st["anchor"]
    if a:
        t("13a", "a chain view was given")
        if chain is None:
            raise SignError("this statement is anchored to block %d: give your chain view to check it" % a["height"], "anchor-unchecked")
        tip = chain.tip_height()
        t("13b", "anchor block %d not above your tip %d" % (a["height"], tip))
        if a["height"] > tip:
            raise SignError("the anchored block is above your chain tip", "anchor-in-future")
        t("13c", "anchor within %d blocks of the tip (it is %d behind)" % (a["window"], tip - a["height"]))
        if tip - a["height"] > a["window"]:
            raise SignError("the anchored block is more than %d blocks behind your tip" % a["window"], "anchor-too-old")
        h = chain.hash_at(a["height"])
        t("13d", "your chain view has block %d" % a["height"])
        if h is None:
            raise SignError("your chain view has no block at height %d" % a["height"], "anchor-unknown-height")
        t("13e", "the anchored hash %s matches your chain at block %d" % (a["hash"][:16] + "...", a["height"]))
        if h != a["hash"]:
            raise SignError("wrong hash at the anchored height: another chain, or a fork", "anchor-mismatch")


def _sig_shape(sig):
    """Section 7: the six fields of chlohen-pq-signature-1, the suite, then hex and lengths. Returns (pk, raw)."""
    if (not isinstance(sig, dict) or set(sig) != SIG_KEYS or sig["format"] != SIG_FMT
            or not all(isinstance(sig[k], str) for k in ("suite", "signer", "public", "sig"))):
        raise SignError("not a ChloHen-PQ signature", "not-a-signature")
    if sig["suite"] not in SUITES:
        raise SignError("unsupported signature suite %r" % sig["suite"], "unsupported-suite")
    if not (_hex(sig["public"], 2 * MLDSA65_PK) and _hex(sig["sig"], 2 * MLDSA65_SIG)):
        raise SignError("damaged signature (hex or lengths)", "damaged")
    return bytes.fromhex(sig["public"]), bytes.fromhex(sig["sig"])


def _mldsa_ok(st, suite, signer, pk, raw):
    from cryptography.exceptions import InvalidSignature
    msg = _msg(st, suite, signer)
    mldsa = _mldsa()   # outside the try: a missing library must not read as a bad signature
    try:
        key = mldsa.MLDSA65PublicKey.from_public_bytes(pk)
        key.verify(raw, msg) if st["v"] == 1 else key.verify(raw, msg, CTX2)
    except (InvalidSignature, ValueError):
        raise SignError("INVALID signature: the statement was changed or the signature is forged", "bad-signature") from None


def _expected(content, sha256):
    return hashlib.sha256(bytes(content)).hexdigest() if content is not None else sha256


# ---------------------------------------------------------------- explain trace
class _Trace:
    """Records each numbered check as it starts. On a refusal, the last check is marked with the error code;
    every earlier check passed. trace=None (the default) records nothing."""
    def __init__(self, out):
        self.out = out

    def __call__(self, step, check):
        if self.out is not None:
            self.out.append({"step": step, "check": check, "result": "pass"})

    def fail(self, code):
        if self.out:
            self.out[-1]["result"] = code


def _traced(fn, trace, *a, **k):
    t = _Trace(trace)
    try:
        return fn(t, *a, **k)
    except SignError as e:
        t.fail(e.code)
        raise


def explain(trace):
    """The trace as readable lines, one per check."""
    return ["%-5s %-5s %s" % (e["step"], "ok" if e["result"] == "pass" else "FAIL", e["check"] + ("" if e["result"] == "pass" else
            "  -> " + e["result"])) for e in trace]


# ---------------------------------------------------------------- a lone signature (section 7.F)
def verify(sig, trusted=None, content=None, sha256=None, network="none", now=None, chain=None, trace=None):
    """A lone signature, in the order of section 7.F. `sig` may be the file's text (strictly parsed) or a dict.
    Returns the statement; raises SignError with .code. A v2 statement whose policy is not "" was made for a
    bundle: callers must show its policy and network (see made_for). Pass a list as `trace` to get each
    numbered check and its result (see explain)."""
    return _traced(_verify, trace, sig, trusted, content, sha256, network, now, chain)


def _verify(t, sig, trusted, content, sha256, network, now, chain):
    t("F1", "parse the signature file strictly")
    sig = _load(sig)                                                                        # 1
    t("F2", "signature fields, suite, hex and lengths, fingerprint matches public key")
    pk, raw = _sig_shape(sig)                                                               # 2
    if fingerprint(pk, sig["suite"]) != sig["signer"]:
        raise SignError("the signer fingerprint does not match the public key", "signer-mismatch")
    if trusted is not None:                                                                 # 3
        t("F3", "signer is a key you trust")
        if isinstance(trusted, dict):
            check_public(trusted)
            want = {trusted["key"]}
        else:
            want = {trusted} if isinstance(trusted, str) else set(trusted)
        if sig["signer"] not in want:
            raise SignError("signed by key %s, which is not the key you trust" % sig["signer"], "untrusted-key")
    t("F4", "statement fields (v1 or v2)")
    st = check_statement(sig["statement"])                                                  # 4
    t("F5", "ML-DSA signature (context %s)" % ("empty, v1" if st["v"] == 1 else CTX2.decode()))
    _mldsa_ok(st, sig["suite"], sig["signer"], pk, raw)                                    # 5
    expect = _expected(content, sha256)                                                     # 6
    if expect is not None:
        t("F6", "content matches the statement's sha256")
        if expect != st["sha256"]:
            raise SignError("the signature is genuine but it is for DIFFERENT content", "wrong-content")
    if st["v"] == 2:                                                                        # 7
        _context(st, network, now, chain, t)
    return st


def made_for(st):
    """What a lone v2 signature was made for, to show the user (section 7.F)."""
    if st.get("v") == 2 and st.get("policy"):
        return "made for the approval policy %s on network %s, not a standalone approval" % (st["policy"], st["network"])
    return None


# ---------------------------------------------------------------- K-of-N approval
def new_policy(name, need, signers):
    """signers: list of signing-key public files (or dicts with key/public/suite/holder)."""
    if not 1 <= need <= len(signers) <= 64:
        raise SignError("need 1 <= need <= number of signers <= 64", "bad-policy")
    out = []
    for s in signers:
        pk = check_public(s) if s.get("format") == PUB_FMT else bytes.fromhex(s["public"])
        fp = fingerprint(pk, s["suite"])
        if any(o["key"] == fp for o in out):
            raise SignError("the same key is listed twice", "bad-policy")
        out.append({"key": fp, "suite": s["suite"], "public": pk.hex(), **({"holder": s["holder"]} if s.get("holder") else {})})
    body = {"format": POLICY_FMT, "name": str(name)[:120], "need": need, "signers": sorted(out, key=lambda o: o["key"])}
    body["id"] = policy_hash(body)[:32]
    return body


def check_policy(policy):
    """Step 1, in its four parts: shape, id, fingerprints, then sorting and threshold."""
    def bad(why):
        raise SignError("bad policy: " + why, "bad-policy")
    p = policy
    if not isinstance(p, dict) or set(p) != POLICY_KEYS or p["format"] != POLICY_FMT:
        bad("not a ChloHen-PQ policy")
    if not _text(p["name"], 0, 120) or not _int(p["need"]) or not isinstance(p["signers"], list) or not _hex(p["id"], 32):
        bad("wrong field types")
    for s in p["signers"]:
        if (not isinstance(s, dict) or not (SIGNER_KEYS <= set(s) <= SIGNER_KEYS | {"holder"}) or not _hex(s["key"], 32)
                or s["suite"] not in SUITES or not _hex(s["public"], 2 * MLDSA65_PK)
                or ("holder" in s and not _text(s["holder"], 0, 120))):
            bad("a signer entry is malformed")
    if policy_hash(p)[:32] != p["id"]:
        raise SignError("the policy was altered (its id does not match)", "policy-altered")
    for s in p["signers"]:
        if fingerprint(bytes.fromhex(s["public"]), s["suite"]) != s["key"]:
            raise SignError("the policy lists a key whose fingerprint does not match", "policy-altered")
    keys = [s["key"] for s in p["signers"]]
    if any(a >= b for a, b in zip(keys, keys[1:], strict=False)):
        bad("signers must be sorted by key, without duplicates")
    if not 1 <= p["need"] <= len(keys) <= 64:
        bad("the threshold is impossible")
    return p


def bundle(policy, sigs, v1=False):
    """A bundle of signatures on one statement: the statement of the first signature by a policy member.
    v1=True makes a legacy chlohen-pq-bundle-1 (only for checking old approvals)."""
    check_policy(policy)
    allowed = {s["key"] for s in policy["signers"]}
    first = next((s for s in sigs if isinstance(s, dict) and s.get("signer") in allowed), sigs[0] if sigs else None)
    st = first.get("statement") if isinstance(first, dict) else None
    if v1:
        return {"format": BUNDLE_FMT, "policy": policy["id"], "statement": st, "signatures": list(sigs)}
    return {"format": BUNDLE2_FMT, "policy": policy_hash(policy), "statement": st, "signatures": list(sigs)}


class Ledger:
    """Approvals already accepted ('policy hash:nonce'). claim() is one atomic check-and-insert (section 8):
    a lock across threads, and an exclusive file lock across processes when a path is given."""
    def __init__(self, path=None):
        import threading
        self.path, self._mem, self._lock = path, {}, threading.Lock()

    def _read(self, f):
        f.seek(0)
        out = {}
        for line in f.read().splitlines():
            k, _, keep = line.partition(" ")
            if k:
                out[k] = int(keep or 0)
        return out

    def claim(self, key, keep_until):
        """True if `key` was new and is now recorded; False if it was already there (a replay)."""
        with self._lock:
            if not self.path:
                if key in self._mem:
                    return False
                self._mem[key] = keep_until
                return True
            import fcntl
            with open(self.path, "a+") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    if key in self._read(f):
                        return False
                    f.seek(0, 2)
                    f.write("%s %d\n" % (key, keep_until))
                    f.flush()
                    os.fsync(f.fileno())
                    return True
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)

    def __contains__(self, key):
        if not self.path:
            return key in self._mem
        if not os.path.exists(self.path):
            return False
        with open(self.path) as f:
            return key in self._read(f)


def _candidates(entries, allowed):
    """Step 14: only entries that claim a policy signer are looked at; everything else is skipped."""
    return [e for e in entries if isinstance(e, dict) and isinstance(e.get("signer"), str) and e["signer"] in allowed]


def _check_entries(entries, st, allowed, t=lambda *a: None):
    """Steps 14 to 16. Returns the distinct policy signers with valid entries."""
    want = canon(st)
    ok = []
    cands = _candidates(entries, allowed)
    t("14", "membership: %d of %d entries claim a policy signer; the rest are skipped" % (len(cands), len(entries)))
    for n, e in enumerate(cands, 1):
        t("15", "candidate %d (signer %s): fields, suite, hex, key, same statement, ML-DSA" % (n, e["signer"][:12]))
        pk, raw = _sig_shape(e)
        if e["public"] != allowed[e["signer"]]["public"]:
            raise SignError("a policy signer's key with a different public key", "key-substitution")
        if canon(e["statement"]) != want:
            raise SignError("a policy signer signed a different statement", "mixed-statements")
        _mldsa_ok(st, e["suite"], e["signer"], pk, raw)
        if e["signer"] not in ok:
            ok.append(e["signer"])
    return ok


def verify_bundle(b, policy, content=None, sha256=None, network="none", now=None, chain=None, ledger=None,
                  allow_v1=False, max_lifetime=MAX_LIFETIME, trace=None):
    """K-of-N approval, checked in exactly the order of section 7 (steps 0 to 18).
    `b` and `policy` may be file text (strictly parsed, step 0) or dicts.
    Returns {'statement', 'signed_by', 'need'}; raises SignError with .code. Pass a list as `trace` to get each
    numbered check and its result (see explain)."""
    return _traced(_verify_bundle, trace, b, policy, content, sha256, network, now, chain, ledger, allow_v1, max_lifetime)


def _verify_bundle(t, b, policy, content, sha256, network, now, chain, ledger, allow_v1, max_lifetime):
    t("0", "parse the policy, then the bundle, strictly")
    policy = _load(policy)                                                                  # 0
    b = _load(b)
    t("1", "policy: shape, id, fingerprints, order and threshold")
    check_policy(policy)                                                                    # 1
    t("2", "you said what is being approved")
    if content is None and sha256 is None:                                                  # 2
        raise SignError("say what is being approved: give the content or its SHA-256", "needs-content")
    expect = _expected(content, sha256)
    t("3", "bundle: format, fields, policy hash")
    if not isinstance(b, dict):
        raise SignError("bad bundle", "bad-bundle")
    if b.get("format") == BUNDLE_FMT:                                                       # 3
        if not allow_v1:
            raise SignError("legacy v1 approval: binds no policy, network or expiry", "legacy-v1")
        return _verify_bundle_v1(b, policy, expect, t)
    if (set(b) != BUNDLE_KEYS or b["format"] != BUNDLE2_FMT or not _hex(b["policy"], 64)
            or not isinstance(b["signatures"], list) or len(b["signatures"]) > MAX_ENTRIES):
        raise SignError("bad bundle", "bad-bundle")
    ph = policy_hash(policy)
    if b["policy"] != ph:
        raise SignError("this bundle is for a different policy", "wrong-policy")
    t("4", "statement fields (v2)")
    st = check_statement(b["statement"], version=2)                                         # 4
    t("5", "statement is for this policy")
    if st["policy"] != ph:                                                                  # 5
        raise SignError("the approvals were signed for a different policy", "wrong-policy")
    t("6", "the approval expires")
    if not st["not_after"]:                                                                 # 6
        raise SignError("an approval must expire (not_after is 0)", "no-expiry")
    t("7", "lifetime %d s within your maximum of %d s" % (st["not_after"] - st["time"], max_lifetime))
    if st["not_after"] - st["time"] > max_lifetime:                                         # 7
        raise SignError("this approval is valid for longer than you accept", "lifetime-too-long")
    t("8", "content matches the statement's sha256")
    if expect != st["sha256"]:                                                              # 8
        raise SignError("the approvals are for DIFFERENT content", "wrong-content")
    t("9", "network %s" % st["network"])
    if st["network"] != (network or "none"):                                                # 9
        raise SignError("this statement is for network %r, not %r" % (st["network"], network or "none"), "wrong-network")
    t("10", "anchored, as an approval for a network must be")
    if st["network"] != "none" and st["anchor"] is None:                                    # 10
        raise SignError("an approval for a network must be anchored to a block", "anchor-required")
    _time_and_anchor(st, now, chain, t)                                                     # 11-13
    allowed = {s["key"]: s for s in policy["signers"]}
    ok = _check_entries(b["signatures"], st, allowed, t)                                    # 14-16
    t("17", "%d distinct valid policy signer(s), %d needed" % (len(ok), policy["need"]))
    if len(ok) < policy["need"]:                                                            # 17
        raise SignError("only %d of the %d required signers approved" % (len(ok), policy["need"]), "below-threshold")
    if ledger is not None:
        t("18", "not seen before (atomic ledger check-and-insert)")
    if ledger is not None and not ledger.claim(ph + ":" + st["nonce"], st["not_after"] + SKEW):   # 18
        raise SignError("this approval was already accepted (replay)", "replay")
    return {"statement": st, "signed_by": ok, "need": policy["need"]}


def _verify_bundle_v1(b, policy, expect, t=lambda *a: None):
    """Section 7.E: a v1 bundle, only when the verifier explicitly allows v1."""
    t("E", "v1 bundle (allowed): fields, policy id, v1 statement, content, signatures, threshold")
    if (set(b) != BUNDLE_KEYS or not _hex(b["policy"], 32) or not isinstance(b["signatures"], list)
            or len(b["signatures"]) > MAX_ENTRIES):
        raise SignError("bad bundle", "bad-bundle")
    if b["policy"] != policy["id"]:
        raise SignError("this bundle is for a different policy", "wrong-policy")
    st = check_statement(b["statement"], version=1)
    if expect != st["sha256"]:
        raise SignError("the approvals are for DIFFERENT content", "wrong-content")
    allowed = {s["key"]: s for s in policy["signers"]}
    ok = _check_entries(b["signatures"], st, allowed, t)
    t("17", "%d distinct valid policy signer(s), %d needed" % (len(ok), policy["need"]))
    if len(ok) < policy["need"]:
        raise SignError("only %d of the %d required signers approved" % (len(ok), policy["need"]), "below-threshold")
    return {"statement": st, "signed_by": ok, "need": policy["need"]}
