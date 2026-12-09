#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""ChloHen-PQ checks: official X-Wing vectors, the fixed ChloHen-PQ vector, every K-of-N way to
rebuild, every way opening must refuse, holder sealing (layer 2) and quantum-safe RBA2 archives."""
import itertools, json, os, shutil, subprocess, sys, tempfile, hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rba2, chlohen_key as CK

V = HERE / "test-vectors" / "chlohen-pq"
res = []
def check(label, cond):
    res.append(bool(cond)); print(("PASS  " if cond else "FAIL  ") + label)
def refuses(fn):
    try:
        fn(); return False
    except (rba2.RBAError, CK.KeyError_, SystemExit):
        return True
sha = lambda b: hashlib.sha256(b).hexdigest()
tree = lambda r: {p.relative_to(r).as_posix(): sha(p.read_bytes()) for p in Path(r).rglob("*") if p.is_file()}

# ---- 1. official X-Wing vectors (draft-connolly-cfrg-xwing-kem-11, Appendix C)
xv = json.loads((V / "xwing-draft-11.json").read_text())
for i, t in enumerate(xv):
    seed = bytes.fromhex(t["seed"])
    check("X-Wing vector %d: public key from seed" % (i + 1), CK.xwing_public(seed).hex() == t["pk"])
    check("X-Wing vector %d: shared secret from ciphertext" % (i + 1), CK.xwing_decaps(seed, bytes.fromhex(t["ct"])).hex() == t["ss"])

# ---- 2. fixed ChloHen-PQ vector
v = json.loads((V / "chlohen-pq-v1.json").read_text())
pub, secs = v["public"], v["sections"]
check("vector: every 3 of 5 sections rebuild the seed (10 ways)",
      all(CK.rebuild_pq(pub, list(c))[0].hex() == v["seed"] for c in itertools.combinations(secs, 3)))
check("vector: 2 sections are refused", refuses(lambda: CK.rebuild_pq(pub, secs[:2])))
check("vector: sealed section opens with the holder's key",
      CK.open_section(bytes.fromhex(v["holder_seed"]), v["sealed_section_2"]) == secs[1])
check("vector: sealed message opens with the rebuilt key",
      CK.open_sealed(bytes.fromhex(v["seed"]), v["sealed_message"]["envelope"]) == v["sealed_message"]["plaintext"].encode())
check("vector: each leaked share traces to its own section only",
      all(CK.trace_share(pub, s["x"], bytes.fromhex(s["y"])) and
          not CK.trace_share(pub, s["x"] % 5 + 1, bytes.fromhex(s["y"])) for s in secs))

# ---- 3. information-theoretic hiding: K-1 shares fit every possible secret byte
s2 = [(s["x"], bytes.fromhex(s["y"])[0]) for s in secs[:2]]
def curve_at(points, x):                  # Lagrange value of the unique degree-2 curve at x (GF(256))
    acc = 0
    for i, (xi, yi) in enumerate(points):
        li = 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                li = CK.gmul(li, CK.gdiv(x ^ xj, xi ^ xj))
        acc ^= CK.gmul(yi, li)
    return acc
fits = sum(1 for k0 in range(256) if all(curve_at([(0, k0)] + s2, x) == y for x, y in s2))
check("2 of 3 shares fit all 256 values of a secret byte equally (one curve each)", fits == 256)

# ---- 4. fresh keys, refusals
pub2, secs2 = CK.new_pq_key(5, 3, holders={1: "A", 2: "B", 3: "C", 4: "D", 5: "E"}, answers={4: "blue heron"}, hints={4: "bird"})
seed2, pk2 = CK.rebuild_pq(pub2, secs2[:3])
check("fresh 3-of-5: rebuilds and matches the public key", CK.xwing_public(seed2) == pk2)
check("locked section opens with its answer", CK.rebuild_pq(pub2, secs2[2:5], {4: "blue heron"})[0] == seed2)
check("locked section refuses a wrong answer", refuses(lambda: CK.rebuild_pq(pub2, secs2[2:5], {4: "crow"})))
bad = json.loads(json.dumps(secs2[1])); y = bytearray.fromhex(bad["y"]); y[5] ^= 1; bad["y"] = y.hex()
try:
    CK.rebuild_pq(pub2, [secs2[0], bad, secs2[2]]); named = False
except CK.KeyError_ as e:
    named = "section 2 is forged" in str(e)
check("a forged share is refused AND named", named)
other_pub, other_secs = CK.new_pq_key(5, 3)
check("sections from a different key are refused", refuses(lambda: CK.rebuild_pq(pub2, [secs2[0], secs2[1], other_secs[2]])))
check("duplicate sections do not count twice", refuses(lambda: CK.rebuild_pq(pub2, [secs2[0], secs2[0], secs2[1]])))
tampered = dict(pub2, public=other_pub["public"])
check("a public file with a swapped key is refused", refuses(lambda: CK.check_pq_public(tampered)))
renamed = json.loads(json.dumps(secs2[3])); renamed["holder"] = "Mallory"
check("relabelling a locked section's holder breaks its lock", refuses(lambda: CK.unlock_pq(renamed, "blue heron")))
check("need must be at least 2", refuses(lambda: CK.new_pq_key(3, 1)))

# ---- 5. layer 2: seal each section to its holder
hseed, hpk = CK.new_holder_key()
env = CK.seal_section(secs2[0], hpk)
check("sealed section opens for its holder", CK.open_section(hseed, env) == secs2[0])
check("sealed section refuses another holder", refuses(lambda: CK.open_section(CK.new_holder_key()[0], env)))
e2 = dict(env); b = bytearray.fromhex(e2["body"]); b[3] ^= 1; e2["body"] = b.hex()
check("altered sealed body is refused", refuses(lambda: CK.open_section(hseed, e2)))
e3 = dict(env); c = bytearray.fromhex(e3["kem_ct"]); c[100] ^= 1; e3["kem_ct"] = c.hex()
check("altered ML-KEM ciphertext is refused", refuses(lambda: CK.open_section(hseed, e3)))
e4 = dict(env); c = bytearray.fromhex(e4["kem_ct"]); c[-3] ^= 1; e4["kem_ct"] = c.hex()
check("altered X25519 ciphertext is refused", refuses(lambda: CK.open_section(hseed, e4)))
e5 = dict(env, label="section 9 of x")
check("altered label is refused", refuses(lambda: CK.open_section(hseed, e5)))

# ---- 6. RBA2 archives sealed to a ChloHen-PQ key (spec 2.4)
T = Path(tempfile.mkdtemp(prefix="chlohen-pq-"))
try:
    src = T / "src"; (src / "docs").mkdir(parents=True)
    (src / "docs/plan.md").write_text("# Treasury recovery plan\nKeep the sections apart.\n" * 40)
    (src / "blob.bin").write_bytes(os.urandom(5000))
    arc = T / "vault.rba2"
    rba2.pack(src, arc, seal_to=pk2)
    hdr = rba2.listing(arc)
    check("archive header says spec 2.4 and names the PQ key", hdr["spec"] == "2.4" and hdr["seal"] == "chlohen-pq-key " + pub2["key"])
    rba2.unpack(arc, T / "out", key=seed2)
    check("archive opens with the rebuilt PQ key, files identical", tree(src) == tree(T / "out"))
    check("archive refuses without a key", refuses(lambda: rba2.unpack(arc, T / "o2")))
    check("archive refuses a different PQ key", refuses(lambda: rba2.unpack(arc, T / "o3", key=CK.new_holder_key()[0])))
    raw = bytearray(arc.read_bytes()); i = raw.find(b'"blob.bin"'); raw[i + 1] = ord("c"); (T / "bad.rba2").write_bytes(raw)
    check("altered archive index is refused", refuses(lambda: rba2.unpack(T / "bad.rba2", T / "o4", key=seed2)))
    # CLI end to end
    kd = T / "keys"
    out = subprocess.run([sys.executable, str(HERE / "rba2.py"), "key", "new", "--pq", "--sections", "4", "--need", "2",
                          "--holder", "1=Vault", "--holder", "2=CFO", "--out", str(kd)], capture_output=True, text=True)
    check("CLI: key new --pq", out.returncode == 0 and (kd / "key.public.json").exists())
    run = lambda *a: subprocess.run([sys.executable, str(HERE / "rba2.py"), *map(str, a)], capture_output=True, text=True)
    r1 = run("pack", src, T / "c.rba2", "--seal-to", kd / "key.public.json")
    r2 = run("unpack", T / "c.rba2", T / "c-out", "--key", kd / "key.public.json", kd / "section-2.json", kd / "section-4.json")
    check("CLI: pack --seal-to and unpack --key with the PQ public file", r1.returncode == 0 and r2.returncode == 0 and tree(src) == tree(T / "c-out"))
    r3 = run("unpack", T / "c.rba2", T / "c-out2", "--key", kd / "section-2.json", kd / "section-4.json")
    check("CLI: PQ sections without the public file are refused clearly", r3.returncode != 0 and "key.public.json" in r3.stderr)
    r4 = run("key", "check", kd / "key.public.json", kd / "section-1.json", kd / "section-3.json")
    check("CLI: key check on a PQ key", r4.returncode == 0)
    check("CLI: section files are private (0600)", oct((kd / "section-1.json").stat().st_mode & 0o777) == "0o600")
finally:
    shutil.rmtree(T)

print("\n%d of %d checks pass" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
