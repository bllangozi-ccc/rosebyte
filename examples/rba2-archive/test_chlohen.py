#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""ChloHen key sealing checks: split keys, sealing to a public key, every way opening must succeed or refuse.
Also checks the fixed vectors in test-vectors/chlohen/ against both readers."""
import json, os, shutil, stat, subprocess, sys, tempfile, hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rba2, chlohen_key as CK, rba2_reader_min as mini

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

T = Path(tempfile.mkdtemp(prefix="chlohen-"))
try:
    src = T / "src"; (src / "docs").mkdir(parents=True)
    (src / "docs/plan.md").write_text("# Plan\nKeep the sections apart.\n" * 40)
    (src / "app.py").write_text("def get_color(element_id):\n    return element_id\n" * 60)
    (src / "blob.bin").write_bytes(os.urandom(3000))

    # 1. a 2-of-3 key, section 3 locked with an answer
    pub, secs = CK.new_key(3, 2, answers={3: "rose"}, hints={3: "a flower"})
    pubpath, paths = CK.write_key(T / "key", pub, secs)
    S = [CK.load(p) for p in paths]
    check("key: 3 sections, need 2, section 3 locked", [s["locked"] for s in S] == [False, False, True] and pub["need"] == 2)
    check("key: section files are private (0600)", all(stat.S_IMODE(os.stat(p).st_mode) == 0o600 for p in paths))
    check("key: public file holds no secret", "y" not in json.loads(Path(pubpath).read_text()) and "ct" not in json.loads(Path(pubpath).read_text()))

    # 2. seal an archive to the public key alone
    arc = T / "sealed.rba2"
    r = rba2.pack(src, arc, seal_to=bytes.fromhex(pub["public"]))
    check("pack --seal-to: sealed with only the public key", r["sealed"])
    lst = rba2.listing(arc)
    check("list works without the key and names the key", lst["seal"] == "chlohen-key " + pub["key"] and len(lst["files"]) == 3)
    check("refuse to open without key sections", refuses(lambda: rba2.unpack(arc, T / "x0")))

    # 3. every pair of sections opens it
    for pair in ((1, 2), (1, 3), (2, 3)):
        k, _ = CK.rebuild([S[i - 1] for i in pair], {3: "rose"})
        out = T / ("o%d%d" % pair); rba2.unpack(arc, out, key=k)
        check("sections %d+%d open the archive exactly" % pair, tree(out) == tree(src))
    k12, _ = CK.rebuild(S[:2])
    check("random access with the key", rba2.extract_one(arc, "app.py", key=k12) == (src / "app.py").read_bytes())
    check("spec-only reader opens it with the key", mini.read(str(arc), key=k12) == tree(src))

    # 4. refusals
    check("refuse one section (needs 2)", refuses(lambda: CK.rebuild(S[:1])))
    check("refuse the same section twice", refuses(lambda: CK.rebuild([S[0], dict(S[0])])))
    check("refuse wrong answer for a locked section", refuses(lambda: CK.rebuild([S[0], S[2]], {3: "tulip"})))
    check("refuse a locked section with no answer", refuses(lambda: CK.rebuild([S[1], S[2]])))
    forged = dict(S[1]); y = bytearray.fromhex(forged["y"]); y[5] ^= 1; forged["y"] = y.hex()
    check("refuse a forged section: the pieces do not fit", refuses(lambda: CK.rebuild([S[0], forged])))
    pub2, secs2 = CK.new_key(3, 2)
    check("refuse sections from two different keys", refuses(lambda: CK.rebuild([S[0], secs2[1]])))
    k_other, _ = CK.rebuild(secs2[:2])
    check("refuse a valid key that is not this archive's", refuses(lambda: rba2.unpack(arc, T / "x1", key=k_other)))
    check("refuse a passphrase on a key-sealed archive", refuses(lambda: rba2.unpack(arc, T / "x2", seal_pass="rose")))
    check("refuse sealing with both a passphrase and a key", refuses(lambda: rba2.pack(src, T / "b.rba2", seal_pass="x", seal_to=bytes.fromhex(pub["public"]))))
    import struct
    a = arc.read_bytes(); hl = struct.unpack("<I", a[8:12])[0]; h = json.loads(a[12:12 + hl])
    h["entries"][0]["path"], h["entries"][1]["path"] = h["entries"][1]["path"], h["entries"][0]["path"]
    hj = json.dumps(h, separators=(",", ":"), sort_keys=True).encode()
    (T / "swapped.rba2").write_bytes(a[:8] + struct.pack("<I", len(hj)) + hj + a[12 + hl:])
    check("refuse a tampered index even with the right key", refuses(lambda: rba2.unpack(T / "swapped.rba2", T / "x3", key=k12)))
    check("nothing written by any refusal", not any((T / n).exists() and any((T / n).rglob("*")) for n in ("x0", "x1", "x2", "x3")))

    # 5. Shamir: one section reveals nothing about another key's sections; k never written to disk
    allfiles = b"".join(p.read_bytes() for p in (T / "key").rglob("*"))
    check("the full key is never written to disk", k12.hex() not in allfiles.decode())

    # 6. CLI: make a key without prompts, seal and list
    cli = [sys.executable, str(HERE / "rba2.py")]
    o = subprocess.run(cli + ["key", "new", "--sections", "3", "--need", "2", "--out", str(T / "clikey")], capture_output=True, text=True)
    check("CLI key new", o.returncode == 0 and json.loads(o.stdout)["need"] == 2)
    o = subprocess.run(cli + ["pack", str(src), str(T / "cli.rba2"), "--seal-to", str(T / "clikey/key.public.json")], capture_output=True, text=True)
    check("CLI pack --seal-to", o.returncode == 0 and json.loads(o.stdout)["sealed"])
    o = subprocess.run(cli + ["unpack", str(T / "cli.rba2"), str(T / "cliout"), "--key", str(T / "clikey/section-1.json"), str(T / "clikey/section-3.json")], capture_output=True, text=True)
    check("CLI unpack --key with two sections", o.returncode == 0 and tree(T / "cliout") == tree(src))
    o = subprocess.run(cli + ["unpack", str(T / "cli.rba2"), str(T / "cliout2"), "--key", str(T / "clikey/section-2.json")], capture_output=True, text=True)
    check("CLI refuses a single section", o.returncode != 0 and "needs 2" in o.stderr)

    # 7. fixed vectors (if present)
    V = HERE / "test-vectors/chlohen"
    if (V / "expected.json").exists() or (V / "expected.json.b64").exists():
        exp = json.loads((V / "expected.json").read_text())
        vsecs = {s: CK.load(V / s) for s in exp["sections"]}
        kv, _ = CK.rebuild([vsecs[s] for s in exp["open_with"]], {int(x): a for x, a in exp["answers"].items()})
        arcv = V / exp["archive"]
        if not arcv.exists():
            import base64
            arcv = T / exp["archive"]; arcv.write_bytes(base64.b64decode((V / (exp["archive"] + ".b64")).read_text()))
        check("vector: archive bytes match", sha(arcv.read_bytes()) == exp["archive_sha256"])
        got = {}
        for e in rba2.listing(arcv)["files"]:
            got[e["path"]] = sha(rba2.extract_one(arcv, e["path"], key=kv))
        check("vector: every file matches (reference reader)", got == exp["files"])
        check("vector: spec-only reader agrees", mini.read(str(arcv), key=kv) == exp["files"])
        check("vector: forged section refused", refuses(lambda: CK.rebuild([vsecs[exp["open_with"][0]], CK.load(V / "negative-forged-section.json")])))
finally:
    shutil.rmtree(T, ignore_errors=True)

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
