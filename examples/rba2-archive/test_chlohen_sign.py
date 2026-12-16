#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen-PQ Sign checks: NIST ACVP ML-DSA-65 vectors, the fixed ChloHen-PQ Sign vector, split-key
backup of signing keys, K-of-N approval, every way verification must refuse, and the rba2 CLI."""
import time, copy, hashlib, itertools, json, os, shutil, subprocess, sys, tempfile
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
    try:
        fn(); return False
    except (S.SignError, ValueError) as e:
        return all(w.lower() in str(e).lower() for w in words)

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
      all(S.verify(s, trusted=k["public"], content=content) == v["statement"] for s, k in zip(v["signatures"], v["keys"])))
check("vector: the 2-of-3 bundle verifies", S.verify_bundle(v["bundle"], v["policy"], content)["signed_by"] ==
      [v["keys"][0]["public"]["key"], v["keys"][2]["public"]["key"]])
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
check("the wrong trusted key is refused", refuses(lambda: S.verify(sig0, key1, content), "not the trusted key"))
check("swapping in another public key is refused", refuses(lambda: S.verify(mut(lambda s: s.update(public=key1["public"])), key0), "does not match"))
other = S.sign(bytes.fromhex(v["keys"][1]["seed"]), v["statement"])
check("another key's signature relabelled as key 0 is refused", refuses(lambda: S.verify({**other, "signer": key0["key"]}, key0), "does not match"))
check("a truncated signature is refused", refuses(lambda: S.verify(mut(lambda s: s.update(sig=s["sig"][:-2])), key0), "wrong lengths"))
check("an unknown suite is refused", refuses(lambda: S.verify(mut(lambda s: s.update(suite="bonsai")), key0), "unsupported"))
check("a damaged public key file is refused", refuses(lambda: S.check_public({**key0, "public": key1["public"]}), "damaged"))
check("verification without a trusted key still proves the signer", S.verify(sig0)["sha256"] == hashlib.sha256(content).hexdigest())

# ---- 4. refusals on approval
pol, sigs = v["policy"], v["signatures"]
check("one signature of a 2-of-3 policy is refused", refuses(lambda: S.verify_bundle(S.bundle(pol, sigs[:1]), pol, content), "only 1 of the 2"))
check("the same signer twice counts once", refuses(lambda: S.verify_bundle(S.bundle(pol, [sigs[0], sigs[0]]), pol, content), "only 1 of the 2"))
outsider_pub, _ = S.new_sign_key(1, 1)
outsider = S.sign(S.rebuild_seed(outsider_pub, _), v["statement"])
check("a signer outside the policy is not counted", refuses(lambda: S.verify_bundle(S.bundle(pol, [sigs[0], outsider]), pol, content), "only 1 of the 2"))
st2 = S.statement(content, label="treasury-transfer-0002", purpose="approve", when=1765324800)
check("signatures on different statements are refused",
      refuses(lambda: S.verify_bundle(S.bundle(pol, [sigs[0], S.sign(bytes.fromhex(v["keys"][1]["seed"]), st2)]), pol, content), "same statement"))
check("an altered policy (threshold 1) is refused", refuses(lambda: S.verify_bundle(v["bundle"], {**pol, "need": 1}, content), "altered"))
check("a bundle for another policy is refused",
      refuses(lambda: S.verify_bundle(v["bundle"], S.new_policy("x", 2, [k["public"] for k in v["keys"]]), content), "different policy"))
check("a bundle on different content is refused", refuses(lambda: S.verify_bundle(v["bundle"], pol, content + b"x"), "different content"))
check("the same key twice in a policy is refused", refuses(lambda: S.new_policy("x", 1, [key0, key0]), "twice"))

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
    check("CLI: checksig with the wrong key fails", r4.returncode != 0 and "not the trusted key" in r4.stderr)
    doc2 = T / "tampered.tar.gz"; b = bytearray(doc.read_bytes()); b[500] ^= 1; doc2.write_bytes(b)
    r5 = run("checksig", doc2, T / "release-1.0.tar.gz.sig", "--signer", T / "ka/key.public.json")
    check("CLI: a tampered file fails", r5.returncode != 0 and "different content" in r5.stderr.lower())
    r6 = run("sign", doc, "--key", T / "ka/key.public.json", T / "ka/section-1.json")
    check("CLI: signing with too few sections fails", r6.returncode != 0 and "needs 2" in r6.stderr)
    rp = run("policy", T / "ka/key.public.json", T / "kb/key.public.json", T / "kc/key.public.json", "--need", "2", "--name", "Release", "--out", T / "policy.json")
    run("sign", doc, "--key", T / "kc/key.public.json", T / "kc/section-2.json", T / "kc/section-3.json", "--out", T / "c.sig",
        "--cosign", T / "release-1.0.tar.gz.sig")
    time.sleep(1.1)                                               # a later approver, a second later: must still combine
    run("sign", doc, "--key", T / "kb/key.public.json", T / "kb/section-1.json", T / "kb/section-3.json", "--out", T / "b2.sig",
        "--cosign", T / "release-1.0.tar.gz.sig")
    r7b = run("checksig", doc, T / "release-1.0.tar.gz.sig", T / "b2.sig", "--policy", T / "policy.json")
    check("CLI: --cosign a second later still combines into a 2-of-3 approval", r7b.returncode == 0 and '"approved_by"' in r7b.stdout)
    rbad = run("sign", T / "policy.json", "--key", T / "kb/key.public.json", T / "kb/section-1.json", T / "kb/section-3.json", "--out", T / "x.sig",
        "--cosign", T / "release-1.0.tar.gz.sig")
    check("CLI: --cosign refuses a signature made for a different file", rbad.returncode != 0 and "different file" in rbad.stderr)
    r7 = run("checksig", doc, T / "release-1.0.tar.gz.sig", T / "c.sig", "--policy", T / "policy.json")
    check("CLI: 2-of-3 approval passes", rp.returncode == 0 and r7.returncode == 0 and '"approved_by"' in r7.stdout)
    r8 = run("checksig", doc, T / "c.sig", "--policy", T / "policy.json")
    check("CLI: 1-of-3 approval fails", r8.returncode != 0 and "only 1 of the 2" in r8.stderr)
finally:
    shutil.rmtree(T)

# ---- regression (16 Dec 2026): without the ML-DSA library, say so; never report a forged signature
_real = S._mldsa
def _no_lib():
    raise S.LibraryMissing('Quantum-safe signatures need a newer cryptography library: pip install "cryptography>=47"')
S._mldsa = _no_lib
try:
    try:
        S.verify(sig0, key0, content); _e = None
    except S.SignError as e:
        _e = e
    check("missing ML-DSA library: verify says so (no-mldsa), not 'INVALID signature'",
          isinstance(_e, S.LibraryMissing) and _e.code == "no-mldsa" and "newer cryptography" in str(_e) and "INVALID" not in str(_e))
    try:
        S.verify_bundle(v["bundle"], v["policy"], content); _e = None
    except S.SignError as e:
        _e = e
    check("missing ML-DSA library: a K-of-N bundle check says so too", isinstance(_e, S.LibraryMissing))
finally:
    S._mldsa = _real
check("with the library back, the same signature verifies", S.verify(sig0, key0, content) == v["statement"])

print("\n%d of %d checks pass" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
