#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen-PQ Sign checks: NIST ACVP ML-DSA-65 vectors, the fixed ChloHen-PQ Sign vector, split-key
backup of signing keys, K-of-N approval, every way verification must refuse, and the rba2 CLI."""
import copy, hashlib, itertools, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import chlohen_sign as S
from cryptography.hazmat.primitives.asymmetric import mldsa

V = HERE / "test-vectors" / "chlohen-pq"
res = []
def check(label, cond):
    res.append(bool(cond)); print(("PASS  " if cond else "FAIL  ") + label)
def refuses(fn, *words):
    """Refused, and either the stable error code equals words[0] or every word appears in the message."""
    try:
        fn(); return False
    except (S.SignError, ValueError) as e:
        return getattr(e, "code", None) == words[0] or all(w.lower() in str(e).lower() for w in words)

VB = lambda *a, **k: S.verify_bundle(*a, allow_v1=True, **k)       # the fixed v1 vector is a legacy approval

# ---- 1. NIST ACVP ML-DSA-65
nist = json.loads((V / "nist-acvp-ml-dsa-65.json").read_text())
kg = nist["keyGen_ML-DSA-65"]
check("NIST keyGen: all %d ML-DSA-65 seeds give the official public key" % len(kg),
      all(S.keypair(bytes.fromhex(t["seed"]))[1].hex().upper() == t["pk"].upper() for t in kg))
ok = 0
for t in nist["sigVer_ML-DSA-65_external_pure"]:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(t["pk"])).verify(
            bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), bytes.fromhex(t["context"]) or None)
        got = True
    except Exception:
        got = False
    ok += got == t["testPassed"]
check("NIST sigVer: %d of %d ML-DSA-65 accept/reject results match" % (ok, len(nist["sigVer_ML-DSA-65_external_pure"])),
      ok == len(nist["sigVer_ML-DSA-65_external_pure"]))

# ---- 2. fixed ChloHen-PQ Sign vector
v = json.loads((V / "chlohen-pq-sign-v1.json").read_text())
content = bytes.fromhex(v["content_hex"])
check("vector: every 2 of 3 sections rebuild each signing seed (9 ways)",
      all(S.rebuild_seed(k["public"], list(c)).hex() == k["seed"] for k in v["keys"] for c in itertools.combinations(k["sections"], 2)))
check("vector: 1 section is refused", all(refuses(lambda k=k: S.rebuild_seed(k["public"], k["sections"][:1]), "needs 2") for k in v["keys"]))
check("vector: all three signatures verify against their trusted keys",
      all(S.verify(s, trusted=k["public"], content=content) == v["statement"] for s, k in zip(v["signatures"], v["keys"], strict=True)))
check("vector: the 2-of-3 bundle verifies", VB(v["bundle"], v["policy"], content)["signed_by"] ==
      [v["keys"][0]["public"]["key"], v["keys"][2]["public"]["key"]])
check("vector: a v1 approval bundle is refused unless v1 is allowed", refuses(lambda: S.verify_bundle(v["bundle"], v["policy"], content), "legacy-v1"))
check("vector: policy id is stable", S.new_policy(v["policy"]["name"], 2, [k["public"] for k in v["keys"]])["id"] == v["policy"]["id"])

# ---- 3. refusals on a signature
sig0, key0, key1 = v["signatures"][0], v["keys"][0]["public"], v["keys"][1]["public"]
def mut(f):
    s = copy.deepcopy(sig0); f(s); return s
check("different content is refused", refuses(lambda: S.verify(sig0, key0, content + b"!"), "different content"))
check("changed amount in the statement is refused", refuses(lambda: S.verify(mut(lambda s: s["statement"].update(label="treasury-transfer-0002")), key0), "invalid"))
check("changed time is refused", refuses(lambda: S.verify(mut(lambda s: s["statement"].update(time=1765324801)), key0), "invalid"))
check("changed content hash is refused", refuses(lambda: S.verify(mut(lambda s: s["statement"].update(sha256="0" * 64)), key0), "invalid"))
def flip(s):
    b = bytearray.fromhex(s["sig"]); b[100] ^= 1; s["sig"] = b.hex()
check("one flipped signature bit is refused", refuses(lambda: S.verify(mut(flip), key0), "invalid"))
check("the wrong trusted key is refused", refuses(lambda: S.verify(sig0, key1, content), "untrusted-key"))
check("swapping in another public key is refused", refuses(lambda: S.verify(mut(lambda s: s.update(public=key1["public"])), key0), "does not match"))
other = S.sign(bytes.fromhex(v["keys"][1]["seed"]), v["statement"])
check("another key's signature relabelled as key 0 is refused", refuses(lambda: S.verify({**other, "signer": key0["key"]}, key0), "does not match"))
check("a truncated signature is refused", refuses(lambda: S.verify(mut(lambda s: s.update(sig=s["sig"][:-2])), key0), "damaged"))
check("an unknown suite is refused", refuses(lambda: S.verify(mut(lambda s: s.update(suite="bonsai")), key0), "unsupported"))
check("a damaged public key file is refused", refuses(lambda: S.check_public({**key0, "public": key1["public"]}), "damaged"))
check("verification without a trusted key still proves the signer", S.verify(sig0)["sha256"] == hashlib.sha256(content).hexdigest())

# ---- 4. refusals on approval
pol, sigs = v["policy"], v["signatures"]
check("one signature of a 2-of-3 policy is refused", refuses(lambda: VB(S.bundle(pol, sigs[:1], v1=True), pol, content), "below-threshold"))
check("the same signer twice counts once", refuses(lambda: VB(S.bundle(pol, [sigs[0], sigs[0]], v1=True), pol, content), "below-threshold"))
outsider_pub, _ = S.new_sign_key(1, 1)
outsider = S.sign(S.rebuild_seed(outsider_pub, _), v["statement"])
check("a signer outside the policy is not counted", refuses(lambda: VB(S.bundle(pol, [sigs[0], outsider], v1=True), pol, content), "below-threshold"))
st2 = S.statement(content, label="treasury-transfer-0002", purpose="approve", when=1765324800)
check("signatures on different statements are refused",
      refuses(lambda: VB(S.bundle(pol, [sigs[0], S.sign(bytes.fromhex(v["keys"][1]["seed"]), st2)], v1=True), pol, content), "mixed-statements"))
check("an altered policy (threshold 1) is refused", refuses(lambda: VB(v["bundle"], {**pol, "need": 1}, content), "altered"))
check("a bundle for another policy is refused",
      refuses(lambda: VB(v["bundle"], S.new_policy("x", 2, [k["public"] for k in v["keys"]]), content), "different policy"))
check("a bundle on different content is refused", refuses(lambda: VB(v["bundle"], pol, content + b"x"), "different content"))
check("the same key twice in a policy is refused", refuses(lambda: S.new_policy("x", 1, [key0, key0]), "twice"))

# ---- 4b. v2 revision 2: the ledger is one atomic check-and-insert, across processes
import multiprocessing as _mp
V2 = json.loads((V / "chlohen-pq-sign-v2.json").read_text())
_good = next(c for c in V2["cases"] if c["name"] == "valid-2-of-3")["inputs"]
_bad = next(c for c in V2["cases"] if c["name"] == "below-threshold")["inputs"]

def _claim(args):
    path, key = args
    return S.Ledger(path).claim(key, 2 ** 40)

def _verify_with_ledger(path):
    i = _good
    try:
        S.verify_bundle(i["bundle_text"], i["policy_text"], sha256=i["expect_sha256"], network=i["network"], now=i["now"],
                        chain=S.FixtureChain(V / "chain" / i["chain"]["fixture"], i["chain"]["tip"]), ledger=S.Ledger(path))
        return "ok"
    except S.SignError as e:
        return e.code

_T = Path(tempfile.mkdtemp(prefix="chlohen-ledger-"))
try:
    with _mp.get_context("fork").Pool(16) as pool:
        wins = pool.map(_claim, [(str(_T / "a.ledger"), "k:1")] * 64)
    check("ledger: 64 concurrent claims of one key from 16 processes: exactly one succeeds", wins.count(True) == 1)
    with _mp.get_context("fork").Pool(8) as pool:
        got = pool.map(_verify_with_ledger, [str(_T / "b.ledger")] * 8)
    check("ledger: 8 processes verify the same approval at once: exactly one accepts, 7 get replay",
          got.count("ok") == 1 and got.count("replay") == 7)
    lp = _T / "c.ledger"
    try:
        S.verify_bundle(_bad["bundle_text"], _bad["policy_text"], sha256=_bad["expect_sha256"], network=_bad["network"], now=_bad["now"],
                        chain=S.FixtureChain(V / "chain" / _bad["chain"]["fixture"], _bad["chain"]["tip"]), ledger=S.Ledger(str(lp)))
    except S.SignError:
        pass
    check("ledger: a refused bundle never writes to the ledger", not lp.exists() or lp.read_text() == "")
    check("ledger: an entry is kept until not_after + 300", _verify_with_ledger(str(lp)) == "ok" and
          lp.read_text().split()[-1] == str(json.loads(_good["bundle_text"])["statement"]["not_after"] + 300))
finally:
    shutil.rmtree(_T)

# ---- 4c. explain trace: every numbered check, the failing one marked with its code
def _run_traced(name):
    c = next(c for c in V2["cases"] if c["name"] == name)
    i, tr = c["inputs"], []
    ch = S.FixtureChain(V / "chain" / i["chain"]["fixture"], i["chain"]["tip"]) if i.get("chain") else None
    try:
        if i["kind"] == "bundle":
            S.verify_bundle(i["bundle_text"], i["policy_text"], sha256=i.get("expect_sha256"), network=i["network"], now=i["now"], chain=ch,
                            allow_v1=i.get("allow_v1", False), max_lifetime=i.get("max_lifetime", S.MAX_LIFETIME), trace=tr)
        else:
            S.verify(i["signature_text"], trusted=i.get("trusted"), sha256=i.get("expect_sha256"), network=i["network"], now=i["now"], chain=ch, trace=tr)
    except S.SignError:
        pass
    return c, tr
_c, _tr = _run_traced("valid-2-of-3")
check("trace: a valid approval passes every step, 0 to 17", [e["step"] for e in _tr][:2] == ["0", "1"] and _tr[-1]["step"] == "17"
      and all(e["result"] == "pass" for e in _tr))
_all_ok = True
for _case in V2["cases"]:
    if _case["expected"][0]["ok"] or _case["inputs"].get("repeat"):
        continue
    _c, _tr = _run_traced(_case["name"])
    _fails = [e for e in _tr if e["result"] != "pass"]
    if not (len(_fails) == 1 and _fails[0] is _tr[-1] and _fails[0]["result"] == _case["expected"][0]["code"]):
        _all_ok = False
        print("   trace mismatch:", _case["name"], _fails)
check("trace: for every refused vector, exactly the last step fails, with the vector's code", _all_ok)
_c, _tr = _run_traced("anchor-mismatch-at-rc0-fork-height")
check("trace: an anchor mismatch is pinned to step 13e", _tr[-1]["step"] == "13e" and _tr[-1]["result"] == "anchor-mismatch")
check("trace: off by default (no list, nothing recorded)", S.verify_bundle(*[next(c for c in V2["cases"] if c["name"] == "valid-2-of-3")["inputs"][k]
      for k in ("bundle_text", "policy_text")], sha256=_good["expect_sha256"], network=_good["network"], now=_good["now"],
      chain=S.FixtureChain(V / "chain" / "zcash-testnet.json", 280001))["signed_by"] is not None)

# ---- 5. fresh keys and sections
pub, secs = S.new_sign_key(5, 3, {1: "A", 2: "B"})
seed = S.rebuild_seed(pub, secs[1:4])
bad = copy.deepcopy(secs[2]); y = bytearray.fromhex(bad["y"]); y[0] ^= 1; bad["y"] = y.hex()
check("fresh 3-of-5 signing key rebuilds", S.keypair(seed)[1].hex() == pub["public"])
check("a forged section is refused and named", refuses(lambda: S.rebuild_seed(pub, [secs[0], secs[1], bad]), "section 3 is forged"))
check("a section of another key is refused", refuses(lambda: S.rebuild_seed(pub, [secs[0], secs[1], S.new_sign_key(5, 3)[1][2]]), "does not belong"))
one_pub, one_secs = S.new_sign_key(2, 1)
check("1-of-2: each section alone is a full backup", all(S.keypair(S.rebuild_seed(one_pub, [s]))[1].hex() == one_pub["public"] for s in one_secs))
check("need must not exceed sections", refuses(lambda: S.new_sign_key(2, 3), "need"))
check("sealing-key sections cannot rebuild a signing key",
      refuses(lambda: S.rebuild_seed(pub, __import__("chlohen_key").new_pq_key(5, 3)[1][:3]), "does not belong"))

# ---- 6. rba2 command line end to end
T = Path(tempfile.mkdtemp(prefix="chlohen-sign-"))
try:
    run = lambda *a: subprocess.run([sys.executable, str(HERE / "rba2.py"), *map(str, a)], capture_output=True, text=True)
    doc = T / "release-1.0.tar.gz"; doc.write_bytes(os.urandom(20000))
    for n in "abc":
        r = run("key", "new", "--sign", "--sections", "3", "--need", "2", "--holder", "1=" + n.upper(), "--out", T / ("k" + n))
        assert r.returncode == 0, r.stderr
    check("CLI: signing key sections are private (0600)", oct((T / "ka" / "section-1.json").stat().st_mode & 0o777) == "0o600")
    r1 = run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json", T / "ka/section-3.json")
    check("CLI: sign writes FILE.sig", r1.returncode == 0 and (T / "release-1.0.tar.gz.sig").exists())
    r2 = run("checksig", doc, T / "release-1.0.tar.gz.sig", "--signer", T / "ka/key.public.json")
    check("CLI: checksig with the trusted key passes", r2.returncode == 0 and '"valid": true' in r2.stdout)
    r3 = run("checksig", doc, T / "release-1.0.tar.gz.sig")
    check("CLI: checksig without --signer warns", r3.returncode == 0 and "warning" in r3.stdout)
    r4 = run("checksig", doc, T / "release-1.0.tar.gz.sig", "--signer", T / "kb/key.public.json")
    check("CLI: checksig with the wrong key fails", r4.returncode != 0 and "[untrusted-key]" in r4.stderr)
    doc2 = T / "tampered.tar.gz"; b = bytearray(doc.read_bytes()); b[500] ^= 1; doc2.write_bytes(b)
    r5 = run("checksig", doc2, T / "release-1.0.tar.gz.sig", "--signer", T / "ka/key.public.json")
    check("CLI: a tampered file fails", r5.returncode != 0 and "different content" in r5.stderr.lower())
    r6 = run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json")
    check("CLI: signing with too few sections fails", r6.returncode != 0 and "needs 2" in r6.stderr)
    rp = run("policy", T / "ka/key.public.json", T / "kb/key.public.json", T / "kc/key.public.json", "--need", "2", "--name", "Release", "--out", T / "policy.json")
    run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json", T / "ka/section-3.json", "--policy", T / "policy.json",
        "--expires", "1h", "--out", T / "a.sig")
    run("sign", doc, "--key", T / "kc/key.public.json", T / "kc/section-2.json", T / "kc/section-3.json", "--policy", T / "policy.json",
        "--cosign", T / "a.sig", "--out", T / "c.sig")
    r7 = run("checksig", doc, T / "a.sig", T / "c.sig", "--policy", T / "policy.json", "--ledger", T / "ledger.txt")
    check("CLI: 2-of-3 approval passes", rp.returncode == 0 and r7.returncode == 0 and '"approved_by"' in r7.stdout)
    r8 = run("checksig", doc, T / "c.sig", "--policy", T / "policy.json")
    r9 = run("checksig", doc, T / "a.sig", T / "c.sig", "--policy", T / "policy.json", "--ledger", T / "ledger.txt")
    check("CLI: the same approval a second time is refused as a replay", r9.returncode != 0 and "[replay]" in r9.stderr)
    r10 = run("checksig", doc, T / "release-1.0.tar.gz.sig", T / "c.sig", "--policy", T / "policy.json")
    check("CLI: a lone signature cannot start an approval bundle (wrong-policy at step 5)", r10.returncode != 0 and "[wrong-policy]" in r10.stderr)
    check("CLI: 1-of-3 approval fails", r8.returncode != 0 and "only 1 of the 2" in r8.stderr)
    bad_json = T / "dup.sig"; bad_json.write_text((T / "release-1.0.tar.gz.sig").read_text().replace('"suite": "ml-dsa-65"', '"suite": "ml-dsa-65", "suite": "ml-dsa-65"', 1))
    r11 = run("checksig", doc, bad_json, "--signer", T / "ka/key.public.json")
    check("CLI: a signature file with a duplicate key is refused [non-canonical]", r11.returncode != 0 and "[non-canonical]" in r11.stderr)
    r12 = run("checksig", doc, T / "a.sig")
    check("CLI: a lone check of a bundle signature says what it was made for", r12.returncode == 0 and "made for the approval policy" in r12.stdout)
    r13 = run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json", T / "ka/section-3.json", "--policy", T / "policy.json",
              "--network", "zcash:05a60a92d99d85997cce3b87616c089f", "--out", T / "x.sig")
    check("CLI: an approval for a network without an anchor is refused at signing", r13.returncode != 0 and "--anchor" in r13.stderr)
    r14 = run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json", T / "ka/section-3.json", "--anchor", "auto", "--out", T / "y.sig")
    check("CLI: --anchor auto needs your node", r14.returncode != 0 and "--chain-rpc" in r14.stderr)
    r15 = run("checksig", doc, T / "a.sig", T / "c.sig", "--policy", T / "policy.json", "--explain")
    check("CLI: --explain lists each check on a valid approval", r15.returncode == 0 and "17    ok" in r15.stderr and '"valid": true' in r15.stdout)
    r16 = run("checksig", doc, T / "c.sig", "--policy", T / "policy.json", "--explain")
    check("CLI: --explain shows where a refusal stopped", r16.returncode != 0 and "FAIL" in r16.stderr and "below-threshold" in r16.stderr)
    rb = json.loads((T / "a.sig").read_text())
    st_ = rb["statement"]
    check("CLI: approvals bind the full 64-hex policy hash", len(st_["policy"]) == 64 and
          st_["policy"] == S.policy_hash(json.loads((T / "policy.json").read_text())))
finally:
    shutil.rmtree(T)

# Regression (16 Dec 2026): without the ML-DSA library, verifying must say so, not report a bad signature.
_real = S._mldsa
def _no_lib():
    raise S.SignError("need cryptography>=47", "no-mldsa")
S._mldsa = _no_lib
try:
    try:
        S._mldsa_ok({"v": 2}, S.SUITE if hasattr(S, "SUITE") else "ML-DSA-65", "00" * 16, b"", b"")
        _code = None
    except S.SignError as e:
        _code = e.code
    check("a missing ML-DSA library is reported as no-mldsa, never as bad-signature", _code == "no-mldsa")
finally:
    S._mldsa = _real

print("\n%d of %d checks pass" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
