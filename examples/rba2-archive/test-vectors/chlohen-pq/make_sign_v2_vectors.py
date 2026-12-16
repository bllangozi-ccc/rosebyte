#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds chlohen-pq-sign-v2.json: positive and negative vectors for ChloHen-PQ Sign statement v2, revision 2
(CHLOHEN-PQ-SIGN-V2.md). Every case gives its inputs as exact file text (policy, bundle, or lone signature), so the
strict-parsing rules can be tested, and its expected result per verification. Anchors use real Zcash blocks from
chain/*.json, including NU8-era Testnet blocks; nothing is a placeholder.

Keys are deterministic; ML-DSA signing is randomised, so signatures are recorded once (verify-only). An existing file
is kept and only re-checked; --rebuild writes a new one. Run from rba2-archive/:
    python3 test-vectors/chlohen-pq/make_sign_v2_vectors.py [--rebuild]
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import chlohen_sign as S  # noqa: E402

OUT = HERE / "chlohen-pq-sign-v2.json"
TESTNET = json.loads((HERE / "chain" / "zcash-testnet.json").read_text())
MAINNET = json.loads((HERE / "chain" / "zcash-mainnet.json").read_text())
T_ID, M_ID = TESTNET["network_id"], MAINNET["network_id"]
T0 = 1765580400                      # fixed statement time (12 Dec 2026 23:00 UTC); every case passes its own `now`
NOW = T0 + 60


def H(doc, h):
    return doc["blocks"][str(h)]["hash"]


def stream(label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"%s|%d" % (label, i)).digest()
        i += 1
    return out[:n]


def text(obj, pretty=False):
    """File text as a tool would write it: compact canonical, or indented with raw non-ASCII (also valid)."""
    if pretty:
        return json.dumps(obj, indent=1, sort_keys=False, ensure_ascii=False)
    return S.canon(obj).decode()


def run_case(case):
    """The reference runner. Every implementation must give exactly these results for every case."""
    i = case["inputs"]
    chain = S.FixtureChain(HERE / "chain" / i["chain"]["fixture"], i["chain"]["tip"]) if i.get("chain") else None
    ledger = S.Ledger()
    results = []
    for _ in range(i.get("repeat", 1)):
        try:
            if i["kind"] == "bundle":
                r = S.verify_bundle(i["bundle_text"], i["policy_text"], sha256=i.get("expect_sha256"), network=i["network"],
                                    now=i["now"], chain=chain, ledger=ledger, allow_v1=i.get("allow_v1", False),
                                    max_lifetime=i.get("max_lifetime", S.MAX_LIFETIME))
                results.append({"ok": True, "signed_by": r["signed_by"]})
            else:
                S.verify(i["signature_text"], trusted=i.get("trusted"), sha256=i.get("expect_sha256"), network=i["network"],
                         now=i["now"], chain=chain)
                results.append({"ok": True})
        except S.SignError as e:
            results.append({"ok": False, "code": e.code})
    return results


def build():
    from cryptography.hazmat.primitives.asymmetric import mldsa
    seeds = [stream(b"chlohen-pq-sign-v2 vector key %d" % k, 32) for k in range(3)]
    pubs = [S.new_sign_key(1, 1, _fixed_seed=sd, _fixed_coeffs=[[b] for b in sd])[0] for sd in seeds]
    for p in pubs:
        p["created"] = T0
    P = S.new_policy("Treasury: 2 of 3 (vector)", 2, pubs)
    Q = S.new_policy("Another policy, same keys (vector)", 2, pubs)
    PH, QH = S.policy_hash(P), S.policy_hash(Q)
    content = b'{"action":"transfer","amount_zat":1250000000,"to":"tm-vector-address","network":"zcash-testnet"}'
    sha = hashlib.sha256(content).hexdigest()
    other_sha = hashlib.sha256(content + b" ").hexdigest()
    nonce = lambda tag: hashlib.sha256(b"nonce|" + tag.encode()).hexdigest()[:32]
    outsider_seed = stream(b"outsider", 32)

    def raw_st(tag, **kw):
        """A statement dict, NOT validated (so invalid ones can be written)."""
        st = {"v": 2, "sha256": sha, "label": "treasury-transfer-0001", "purpose": "approve", "time": T0, "nonce": nonce(tag),
              "policy": PH, "network": T_ID, "not_after": T0 + 3600,
              "anchor": {"height": 280000, "hash": H(TESTNET, 280000), "window": 10}}
        st.update(kw)
        return st

    def sign_raw(seed, st, ctx=True):
        """Sign any statement dict exactly as section 3 says (also invalid ones, for tests). ctx=False signs with
        the empty ML-DSA context, as v1 does, to prove the v2 context is enforced."""
        sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        pk = sk.public_key().public_bytes_raw()
        fp = S.fingerprint(pk)
        msg = (S.DOMAIN if st.get("v") == 1 else S.DOMAIN2) + S.canon({"statement": st, "suite": "ml-dsa-65", "signer": fp})
        raw = sk.sign(msg, S.CTX2) if (ctx and st.get("v") != 1) else sk.sign(msg)
        return {"format": S.SIG_FMT, "suite": "ml-dsa-65", "signer": fp, "public": pk.hex(), "statement": st, "sig": raw.hex()}

    def signed(st, who=(0, 1, 2)):
        return [sign_raw(seeds[k], st) for k in who]

    def bdl(sigs, st=None, policy_hash=PH, fmt=S.BUNDLE2_FMT):
        first = next(x for x in sigs if isinstance(x, dict) and "statement" in x)
        return {"format": fmt, "policy": policy_hash, "statement": st if st is not None else first["statement"],
                "signatures": list(sigs)}

    cases = []
    good_chain = {"fixture": "zcash-testnet.json", "tip": 280001}

    def case(name, why, bundle_text, expected, policy_text=None, network=T_ID, now=NOW, chain=good_chain, expect=sha, **extra):
        inputs = {"kind": "bundle", "policy_text": policy_text if policy_text is not None else text(P),
                  "bundle_text": bundle_text, "network": network, "now": now, "chain": chain}
        if expect is not None:
            inputs["expect_sha256"] = expect
        inputs.update(extra)
        cases.append({"name": name, "why": why, "inputs": inputs, "expected": expected})

    def lone(name, why, sig_text, expected, trusted=None, network="none", now=NOW, chain=None, expect=sha):
        inputs = {"kind": "signature", "signature_text": sig_text, "network": network, "now": now, "chain": chain}
        if trusted is not None:
            inputs["trusted"] = trusted
        if expect is not None:
            inputs["expect_sha256"] = expect
        cases.append({"name": name, "why": why, "inputs": inputs, "expected": expected})

    no = lambda code: [{"ok": False, "code": code}]
    base = raw_st("base")
    sig = signed(base)
    k0, k1, k2 = (s["signer"] for s in sig)
    ok02 = [{"ok": True, "signed_by": [k0, k2]}]
    good = text(bdl([sig[0], sig[2]]))

    # ---------------------------------------------------------------- positive
    case("valid-2-of-3", "two of three policy signers approve; anchor 280000, window 10, tip 280001", good, ok02)
    case("valid-3-of-3", "all three policy signers approve; each counted once", text(bdl(sig)), [{"ok": True, "signed_by": [k0, k1, k2]}])
    s_nu8 = raw_st("nu8-activation", anchor={"height": 4726000, "hash": H(TESTNET, 4726000), "window": 144})
    case("valid-anchor-nu8-activation", "anchored to the real NU8 activation block 4,726,000 on public Testnet; tip 4,726,001",
         text(bdl(signed(s_nu8, (0, 1)))), [{"ok": True, "signed_by": [k0, k1]}], chain={"fixture": "zcash-testnet.json", "tip": 4726001})
    s_rec = raw_st("nu8-recent", anchor={"height": 4741181, "hash": H(TESTNET, 4741181), "window": 144})
    case("valid-anchor-10-below-tip", "anchored 10 blocks below the tip (4,741,181 at tip 4,741,191), as section 9 advises",
         text(bdl(signed(s_rec, (1, 2)))), [{"ok": True, "signed_by": [k1, k2]}], chain={"fixture": "zcash-testnet.json", "tip": 4741191})
    out_other = sign_raw(outsider_seed, raw_st("outsider-other"))
    case("valid-outsider-cannot-veto", "an outside key signed a DIFFERENT statement and was appended; it is skipped, not a refusal",
         text(bdl([sig[0], out_other, sig[2]])), ok02)
    case("valid-junk-entries-skipped", "entries that are not objects, or claim no policy signer, are skipped (guess 3)",
         text(bdl([42, "x", None, [], {"signer": 7}, {"note": "hello"}, sig[0], sig[2]])), ok02)
    s_none = raw_st("no-network", network="none", anchor=None)
    case("valid-network-none-unanchored", "an approval for no chain needs no anchor", text(bdl(signed(s_none, (0, 2)))), ok02,
         network="none", chain=None)
    s_uni = raw_st("unicode-label", label="Zahlung £1 250 · é ✓ 🚀   \"quoted\" \\ back\x7fslash")
    sig_uni = signed(s_uni, (0, 2))
    case("valid-pretty-file-raw-unicode", "the bundle file is indented and holds raw non-ASCII and DEL in the label; whitespace and "
         "escape choices are allowed, and the message is built from the canonical form", text(bdl(sig_uni), pretty=True), ok02)
    s_astral = raw_st("astral-300", label="\U0001F680" * 300)
    case("valid-label-300-code-points", "300 x U+1F680 is 300 code points (600 UTF-16 units): allowed",
         text(bdl(signed(s_astral, (0, 2)))), ok02)
    case("replay", "the same accepted approval presented again to the same ledger", good, ok02 + no("replay"), repeat=2)
    s_v1 = {"v": 1, "sha256": sha, "label": "legacy", "purpose": "approve", "time": T0}
    v1b = bdl(signed(s_v1, (0, 1)), policy_hash=P["id"], fmt=S.BUNDLE_FMT)
    case("valid-v1-when-allowed", "a v1 bundle, with v1 explicitly allowed (section 7.E)", text(v1b), [{"ok": True, "signed_by": [k0, k1]}],
         allow_v1=True, chain=None)

    # ---------------------------------------------------------------- boundaries (each is the last value still accepted)
    case("boundary-clock-skew-300", "the statement time is exactly 300 seconds ahead of the verifier: still accepted", good, ok02,
         now=T0 - 300)
    case("boundary-at-not-after", "the verifier clock equals not_after: still accepted", good, ok02, now=T0 + 3600)
    s_win = raw_st("window-exact", anchor={"height": 280000, "hash": H(TESTNET, 280000), "window": 10})
    case("boundary-window-exact", "tip 280010 minus anchor height 280000 equals the window of 10: still accepted",
         text(bdl(signed(s_win, (0, 2)))), ok02, chain={"fixture": "zcash-testnet.json", "tip": 280010})
    case("boundary-anchor-at-tip", "the anchor is the tip itself: still accepted (though section 9 advises 10 below)", good, ok02,
         chain={"fixture": "zcash-testnet.json", "tip": 280000})
    s_max = raw_st("lifetime-exact", not_after=T0 + 30 * 86400)
    case("boundary-lifetime-exact", "valid for exactly 30 days, the default maximum: still accepted", text(bdl(signed(s_max, (0, 2)))), ok02)
    s_eq = raw_st("not-after-equals-time", not_after=T0)
    case("boundary-not-after-equals-time", "not_after equal to time is allowed (not_after >= time); verifier clock at that second",
         text(bdl(signed(s_eq, (0, 2)))), ok02, now=T0)
    s_wmax = raw_st("window-max", anchor={"height": 280000, "hash": H(TESTNET, 280000), "window": 100000})
    case("boundary-window-100000", "the largest window, 100000: allowed", text(bdl(signed(s_wmax, (0, 2)))), ok02)
    s_p40 = raw_st("purpose-40", purpose="p" * 40, label="")
    case("boundary-purpose-40-empty-label", "a 40-character purpose and an empty label: allowed", text(bdl(signed(s_p40, (0, 2)))), ok02)
    bad_st_list = [("bad-statement-purpose-41", dict(purpose="p" * 41)), ("bad-statement-purpose-empty", dict(purpose="")),
                   ("bad-statement-window-100001", dict(anchor={"height": 280000, "hash": H(TESTNET, 280000), "window": 100001}))]
    for name_, kw_ in bad_st_list:
        st_ = raw_st(name_, **kw_)
        case(name_, "just past a limit: " + ", ".join(kw_), text(bdl([sig[0], sig[2]], st=st_)), no("bad-statement"))
    case("boundary-256-entries", "exactly 256 entries: allowed", text(bdl([None] * 254 + [sig[0], sig[2]])), ok02)
    case("boundary-nested-64-deep", "an extra field nested exactly 64 levels deep is still valid JSON; it is then a bad bundle",
         good[:-1] + ',"note":' + '[' * 63 + ']' * 63 + '}', no("bad-bundle"))

    # ---------------------------------------------------------------- step 0: parsing
    case("bad-json-truncated", "the bundle file is cut short", good[:-40], no("bad-json"))
    case("bad-json-top-level-array", "the bundle file is a JSON array", "[" + good + "]", no("bad-json"))
    case("bad-json-nan", "NaN is not JSON", good.replace('"time":%d' % T0, '"time":NaN', 1), no("bad-json"))
    case("bad-json-bom", "a byte-order mark before the bundle", "﻿" + good, no("bad-json"))
    deep = good[:-1] + ',"note":' + '[' * 64 + ']' * 64 + '}'
    case("bad-json-nested-65-deep", "an array nested 65 levels deep inside the bundle (64 is the limit)", deep, no("bad-json"))
    case("bad-json-raw-control-character", "a raw (unescaped) tab inside the label string",
         good.replace('"label":"treasury-transfer-0001"', '"label":"treasury\ttransfer"', 1), no("bad-json"))
    case("bad-json-beats-non-canonical", "invalid JSON that also has a non-canonical number: validity is decided first",
         good.replace('"time":%d' % T0, '"time":%d.0' % T0, 1)[:-10], no("bad-json"))
    case("non-canonical-duplicate-key", "\"time\" written twice in one statement",
         good.replace('"time":%d' % T0, '"time":%d,"time":%d' % (T0, T0), 1), no("non-canonical"))
    case("non-canonical-time-1.0", "time written as 1765580400.0", good.replace('"time":%d' % T0, '"time":%d.0' % T0, 1), no("non-canonical"))
    case("non-canonical-exponent", "time written as 1.7655804e9", good.replace('"time":%d' % T0, '"time":1.7655804e9', 1), no("non-canonical"))
    case("non-canonical-negative-zero", "window written as -0", good.replace('"window":10', '"window":-0', 1), no("non-canonical"))
    case("non-canonical-lone-surrogate", "a lone surrogate \\ud800 in the label",
         good.replace('"label":"treasury-transfer-0001"', '"label":"treasury\\ud800"', 1), no("non-canonical"))
    case("non-canonical-in-outsider-entry", "a duplicate key inside an outsider's entry: the file must be well-formed as a whole",
         good.replace('"signatures":[', '"signatures":[{"signer":"x","signer":"y"},', 1), no("non-canonical"))
    case("bad-json-policy-first", "both files are broken: the policy is parsed first", good[:-5], no("bad-json"),
         policy_text=text(P)[:-5])

    # ---------------------------------------------------------------- step 1: policy
    def pol_text(mut, rehash=True):
        p = copy.deepcopy(P)
        mut(p)
        if rehash:
            p["id"] = S.policy_hash(p)[:32]
        return text(p)
    case("bad-policy-missing-field", "the policy has no name", good, no("bad-policy"), policy_text=pol_text(lambda p: p.pop("name")))
    case("bad-policy-need-string", "need written as \"2\"", good, no("bad-policy"), policy_text=pol_text(lambda p: p.update(need="2")))
    case("policy-altered-threshold", "the threshold edited without changing the id", good, no("policy-altered"),
         policy_text=pol_text(lambda p: p.update(need=1), rehash=False))
    case("policy-altered-fingerprint", "a signer's key field no longer matches its public key (id recomputed so it matches)", good,
         no("policy-altered"), policy_text=pol_text(lambda p: p["signers"][0].update(key="0" * 32)))
    case("bad-policy-unsorted", "signers out of order (id recomputed so it matches); sorting is checked after the fingerprints", good,
         no("bad-policy"), policy_text=pol_text(lambda p: p["signers"].reverse()))
    case("bad-policy-holder-too-long", "a signer's holder name of 121 code points (id recomputed)", good, no("bad-policy"),
         policy_text=pol_text(lambda p: p["signers"][0].update(holder="h" * 121)))
    case("bad-policy-threshold-impossible", "need 4 of 3 (id recomputed)", good, no("bad-policy"),
         policy_text=pol_text(lambda p: p.update(need=4)))
    case("bad-policy-signer-suite", "a signer's suite is not ml-dsa-65; the id is left as it was, so the shape check must come first",
         good, no("bad-policy"), policy_text=pol_text(lambda p: p["signers"][0].update(suite="slh-dsa-shake-128s"), rehash=False))
    case("bad-policy-key-length", "a signer's public key is 1951 bytes (id recomputed)", good, no("bad-policy"),
         policy_text=pol_text(lambda p: p["signers"][0].update(public=p["signers"][0]["public"][:-2])))

    # ---------------------------------------------------------------- steps 2 and 3: request and bundle
    case("needs-content", "the verifier does not say what it approves", good, no("needs-content"), expect=None)
    case("legacy-v1", "a v1 bundle when v1 is not allowed", text(v1b), no("legacy-v1"))
    xb = bdl([sig[0], sig[2]])
    xb["note"] = "extra"
    case("bad-bundle-extra-field", "the bundle has a field it should not", text(xb), no("bad-bundle"))
    case("bad-bundle-257-entries", "more than 256 entries", text(bdl([None] * 255 + [sig[0], sig[2]])), no("bad-bundle"))
    case("wrong-policy-bundle", "a bundle naming policy Q (same keys) checked against policy P", text(bdl([sig[0], sig[2]], policy_hash=QH)),
         no("wrong-policy"))
    s_q = raw_st("statement-for-q", policy=QH)
    case("wrong-policy-statement", "the bundle names P but the approvals were signed for Q (same keys)", text(bdl(signed(s_q, (0, 2)))),
         no("wrong-policy"))

    # ---------------------------------------------------------------- step 4: statement fields
    def bad_st(name, why, **kw):
        st = raw_st("bad-" + name, **kw)
        case(name, why, text(bdl([sig[0], sig[2]], st=st)), no("bad-statement"))
    st_extra = dict(base, extra=1)
    case("bad-statement-extra-field", "a statement with an eleventh field", text(bdl([sig[0], sig[2]], st=st_extra)), no("bad-statement"))
    bad_st("bad-statement-time-true", "time written as true", time=True)
    bad_st("bad-statement-time-string", "time written as \"1765580400\"", time=str(T0))
    bad_st("bad-statement-upper-hex", "the nonce in upper-case hex", nonce=nonce("x").upper())
    bad_st("bad-statement-not-after-before-time", "not_after earlier than time", not_after=T0 - 1)
    bad_st("bad-statement-label-301", "301 code points in the label", label="\U0001F680" * 301)
    bad_st("bad-statement-short-policy", "the 32-hex policy id instead of the 64-hex policy hash", policy=P["id"])
    bad_st("bad-statement-network-grammar", "upper case in the network prefix", network="Zcash:" + T_ID.split(":")[1])
    bad_st("bad-statement-time-too-big", "time above 2^53 - 1", time=2 ** 53)
    bad_st("bad-statement-height-too-big", "anchor height 2^53, one above the largest integer allowed",
           anchor={"height": 2 ** 53, "hash": H(TESTNET, 280000), "window": 10})
    bad_st("bad-statement-window-zero", "anchor window 0", anchor={"height": 280000, "hash": H(TESTNET, 280000), "window": 0})
    case("bad-statement-v1-in-v2-bundle", "a v1 statement inside a chlohen-pq-bundle-2", text(bdl(signed(s_v1, (0, 1)))), no("bad-statement"))
    case("bad-statement-v2-in-v1-bundle", "a v2 statement inside a chlohen-pq-bundle-1, with v1 allowed (section 7.E)",
         text(bdl(signed(raw_st("v2-in-v1"), (0, 1)), policy_hash=P["id"], fmt=S.BUNDLE_FMT)), no("bad-statement"), allow_v1=True)

    # ---------------------------------------------------------------- steps 5 to 13
    s_noexp = raw_st("no-expiry", not_after=0)
    case("no-expiry", "an approval with not_after = 0", text(bdl(signed(s_noexp, (0, 2)))), no("no-expiry"))
    s_long = raw_st("lifetime", not_after=T0 + 31 * 86400)
    case("lifetime-too-long", "valid for 31 days; the default maximum is 30", text(bdl(signed(s_long, (0, 2)))), no("lifetime-too-long"))
    case("lifetime-verifier-setting", "valid for 1 hour, verifier accepts at most 10 minutes", good, no("lifetime-too-long"), max_lifetime=600)
    case("wrong-content", "the verifier is approving different content", good, no("wrong-content"), expect=other_sha)
    case("wrong-network", "a Testnet approval, verifier acting on Mainnet", good, no("wrong-network"), network=M_ID,
         chain={"fixture": "zcash-mainnet.json", "tip": 5})
    s_noanc = raw_st("no-anchor", anchor=None)
    case("anchor-required", "an approval for Testnet without an anchor", text(bdl(signed(s_noanc, (0, 2)))), no("anchor-required"))
    case("not-yet-valid", "the statement time is 301 seconds ahead of the verifier", good, no("not-yet-valid"), now=T0 - 301)
    case("expired", "the verifier clock is one second after not_after", good, no("expired"), now=T0 + 3601)
    case("anchor-unchecked", "an anchored approval, and no chain view given", good, no("anchor-unchecked"), chain=None)
    s_fut = raw_st("anchor-in-future", anchor={"height": 10, "hash": H(TESTNET, 10), "window": 5})
    case("anchor-in-future", "anchor at height 10, verifier tip 5", text(bdl(signed(s_fut, (1, 2)))), no("anchor-in-future"),
         chain={"fixture": "zcash-testnet.json", "tip": 5})
    s_old = raw_st("anchor-too-old", anchor={"height": 2, "hash": H(TESTNET, 2), "window": 5})
    case("anchor-too-old", "anchor at height 2, tip 10, window 5", text(bdl(signed(s_old, (1, 2)))), no("anchor-too-old"),
         chain={"fixture": "zcash-testnet.json", "tip": 10})
    s_unk = raw_st("anchor-unknown-height", anchor={"height": 500, "hash": "00" * 32, "window": 100000})
    case("anchor-unknown-height", "anchor at height 500, tip 100400, window 100000: the chain view has no block 500 (the corrected "
         "case from the review)", text(bdl(signed(s_unk, (1, 2)))), no("anchor-unknown-height"),
         chain={"fixture": "zcash-testnet.json", "tip": 100400})
    s_wrong = raw_st("wrong-hash-right-height", anchor={"height": 280000, "hash": H(TESTNET, 279999), "window": 10})
    case("anchor-mismatch-neighbour", "the real hash of block 279999 claimed for height 280000", text(bdl(signed(s_wrong, (0, 1)))),
         no("anchor-mismatch"))
    s_main = raw_st("mainnet-hash-on-testnet", anchor={"height": 5, "hash": H(MAINNET, 5), "window": 10})
    case("anchor-mismatch-mainnet-on-testnet", "the real Mainnet block 5 hash at Testnet height 5", text(bdl(signed(s_main, (0, 1)))),
         no("anchor-mismatch"), chain={"fixture": "zcash-testnet.json", "tip": 10})
    s_fork = raw_st("fork-neighbour", anchor={"height": 4727361, "hash": H(TESTNET, 4727360), "window": 144})
    case("anchor-mismatch-at-rc0-fork-height", "at height 4,727,361 (where Zebra 8.0.0-rc.0 left public Testnet) a hash other than "
         "the canonical one is refused", text(bdl(signed(s_fork, (0, 2)))), no("anchor-mismatch"),
         chain={"fixture": "zcash-testnet.json", "tip": 4727362})

    # ---------------------------------------------------------------- steps 14 to 17: signatures and threshold
    e_nosig = {k: v for k, v in sig[1].items() if k != "sig"}
    case("not-a-signature", "a policy signer's entry has no sig field", text(bdl([sig[0], e_nosig])), no("not-a-signature"))
    case("not-a-signature-format", "a policy signer's entry has all six fields but another format name",
         text(bdl([sig[0], dict(sig[2], format="chlohen-pq-signature-9")])), no("not-a-signature"))
    case("unsupported-suite", "a policy signer's entry names another suite", text(bdl([sig[0], dict(sig[1], suite="slh-dsa-shake-128s")])),
         no("unsupported-suite"))
    case("damaged-upper-hex", "a policy signer's public key in upper-case hex", text(bdl([sig[0], dict(sig[1], public=sig[1]["public"].upper())])),
         no("damaged"))
    case("damaged-truncated", "a policy signer's signature one byte short", text(bdl([sig[0], dict(sig[1], sig=sig[1]["sig"][:-2])])),
         no("damaged"))
    case("not-a-signature-extra-field", "a policy signer's entry has a seventh field", text(bdl([sig[0], dict(sig[1], note="x")])),
         no("not-a-signature"))
    s_w1 = raw_st("window-one", anchor={"height": 280000, "hash": H(TESTNET, 280000), "window": 1})
    w1 = signed(s_w1, (0, 2))
    w1_true = copy.deepcopy(w1[1])
    w1_true["statement"]["anchor"]["window"] = True
    case("mixed-statements-true-vs-1", "a co-signer's statement says window: true where the bundle says window: 1; equal as parsed "
         "objects in some languages, different as canonical bytes (review point 3)", text(bdl([w1[0], w1_true], st=s_w1)),
         no("mixed-statements"))
    sub = dict(sig[1], public=sig[2]["public"])
    case("key-substitution", "a policy signer's key with another policy key's public key", text(bdl([sig[0], sub])), no("key-substitution"))
    other = sign_raw(seeds[1], raw_st("other-nonce"))
    case("mixed-statements", "a policy signer signed the same request with a different nonce", text(bdl([sig[0], other])),
         no("mixed-statements"))
    flip = copy.deepcopy(sig[2])
    b = bytearray.fromhex(flip["sig"])
    b[200] ^= 1
    flip["sig"] = b.hex()
    case("bad-signature", "one flipped bit in a policy signer's signature", text(bdl([sig[0], flip])), no("bad-signature"))
    noctx = sign_raw(seeds[2], base, ctx=False)
    case("bad-signature-empty-context", "a correct v2 message signed with the empty ML-DSA context (as v1 does): the v2 context is "
         "enforced inside the signature", text(bdl([sig[0], noctx])), no("bad-signature"))
    case("below-threshold", "one valid signature of a 2-of-3 policy", text(bdl([sig[0]])), no("below-threshold"))
    case("same-signer-twice", "one signer twice counts once", text(bdl([sig[0], sig[0]])), no("below-threshold"))
    out_same = sign_raw(outsider_seed, base)
    case("outsider-not-counted", "a valid signature from a key outside the policy is not counted", text(bdl([sig[0], out_same])),
         no("below-threshold"))
    case("per-signature-order-1", "entry 1 has a bad signature, entry 2 a substituted key: entries are checked one at a time, so "
         "bad-signature (guess 2)", text(bdl([flip, sub])), no("bad-signature"))
    case("per-signature-order-2", "the same two entries the other way round: key-substitution", text(bdl([sub, flip])), no("key-substitution"))

    # ---------------------------------------------------------------- precedence pairs
    case("pair-policy-altered-before-needs-content", "an altered policy and no expected content", good, no("policy-altered"), expect=None,
         policy_text=pol_text(lambda p: p.update(need=1), rehash=False))
    st_up = raw_st("pair-upper", nonce=nonce("x").upper())
    case("pair-wrong-policy-before-bad-statement", "the bundle names Q and its statement has upper-case hex: step 3 comes before step 4",
         text(bdl([sig[0], sig[2]], st=st_up, policy_hash=QH)), no("wrong-policy"))
    case("pair-lifetime-before-content", "valid for 31 days and for different content", text(bdl(signed(s_long, (0, 2)))),
         no("lifetime-too-long"), expect=other_sha)
    case("pair-content-before-expired", "different content and expired", good, no("wrong-content"), expect=other_sha, now=T0 + 3601)
    case("pair-network-before-anchor", "wrong network and a wrong anchor hash", text(bdl(signed(s_wrong, (0, 1)))), no("wrong-network"),
         network=M_ID)
    case("pair-statement-checks-before-signatures", "expired and a flipped signature bit", text(bdl([sig[0], flip])), no("expired"),
         now=T0 + 3601)

    # ---------------------------------------------------------------- lone signatures (section 7.F)
    lone_st = {"v": 2, "sha256": sha, "label": "release.tar.gz", "purpose": "sign", "time": T0, "nonce": nonce("lone"), "policy": "",
               "network": "none", "not_after": 0, "anchor": None}
    lsig = sign_raw(seeds[0], lone_st)
    lone("lone-valid", "a lone v2 signature with no network, policy or expiry", text(lsig), [{"ok": True}], trusted=k0)
    lone("lone-untrusted-key", "a genuine lone signature by a key the verifier does not trust", text(lsig), no("untrusted-key"), trusted=k1)
    lone("lone-signer-mismatch", "the signer field names another key", text(dict(lsig, signer=k1)), no("signer-mismatch"))
    lone("lone-v1-accepted", "a lone v1 signature still proves who signed what", text(sign_raw(seeds[0], s_v1)), [{"ok": True}], trusted=k0)
    lone("lone-taken-from-bundle", "a signature taken from a bundle verifies alone (the verifier must show its policy and network)",
         text(sig[0]), [{"ok": True}], network=T_ID, chain=good_chain)
    lone("lone-wrong-network", "a Testnet signature checked by a verifier on no network", text(sig[0]), no("wrong-network"))
    lone("lone-wrong-content", "different content", text(lsig), no("wrong-content"), expect=other_sha)
    lone("lone-expired", "a lone signature checked after its not_after", text(sig[0]), no("expired"), network=T_ID, now=T0 + 3601,
         chain=good_chain)
    lone("lone-bad-json", "the signature file is cut short", text(lsig)[:-3], no("bad-json"))
    lone("lone-non-canonical", "the signature file has a duplicate key",
         text(lsig).replace('"suite":"ml-dsa-65"', '"suite":"ml-dsa-65","suite":"ml-dsa-65"', 1), no("non-canonical"))
    lone("lone-empty-context", "a v2 statement signed with the empty context", text(sign_raw(seeds[0], lone_st, ctx=False)),
         no("bad-signature"))
    lone("lone-bad-statement", "a lone signature whose statement has upper-case hex",
         text(dict(lsig, statement=dict(lone_st, nonce=nonce("lone").upper()))), no("bad-statement"))

    return {"note": "ChloHen-PQ Sign statement v2 vectors, revision 2 (see CHLOHEN-PQ-SIGN-V2.md). Each case gives its inputs as "
                    "exact file text and the expected result per verification (a 'repeat' case reuses one ledger). Anchors are real "
                    "Zcash blocks from chain/*.json. Signatures are randomised and recorded once: verify-only. AiA (AI-assisted).",
            "network_ids": {"testnet": T_ID, "mainnet": M_ID},
            "keys": [{"seed": sd.hex(), "public": p} for sd, p in zip(seeds, pubs, strict=True)],
            "policies": {"P": P, "Q": Q, "P_hash": PH, "Q_hash": QH}, "content_hex": content.hex(), "cases": cases}


def main():
    rebuild = "--rebuild" in sys.argv
    doc = build() if (rebuild or not OUT.exists()) else json.loads(OUT.read_text())
    bad = []
    for c in doc["cases"]:
        got = run_case(c)
        if got != c["expected"]:
            bad.append((c["name"], got, c["expected"]))
    for name, got, want in bad:
        print("MISMATCH", name, "got", got, "want", want)
    codes = sorted({r["code"] for c in doc["cases"] for r in c["expected"] if not r["ok"]})
    written = False
    if not bad and (rebuild or not OUT.exists()):
        OUT.write_text(json.dumps(doc, indent=1) + "\n")
        written = True
    print("%s: %d cases, %d error codes covered, %d mismatches%s" % (OUT.name, len(doc["cases"]), len(codes), len(bad),
                                                                     " (written)" if written else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
