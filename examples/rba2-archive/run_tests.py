#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""RBA2 conformance suite (spec rev 2.2): every vector against the reference AND the spec-only
reader, every negative vector refused by both, plus robustness checks. Run from the bundle folder.
Works with binary vectors (*.rba2) or the base64 copies used on GitHub (*.rba2.b64)."""
import os, sys, json, hashlib, shutil, tempfile, base64
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rba2, rba2_reader_min as mini, rbsd3

TV, PW = HERE / "test-vectors", "correct horse battery staple"
DEMO = str(TV / "rbsd_demo.json")
sha = lambda b: hashlib.sha256(b).hexdigest()
results = []
tmp = Path(tempfile.mkdtemp(prefix="rba2test-"))


def check(label, cond):
    results.append(bool(cond)); print(("PASS  " if cond else "FAIL  ") + label)


def vec(path):
    """Path to a binary vector; decodes the .b64 copy (GitHub) into a temp file if needed."""
    p = Path(path)
    if p.exists():
        return p
    b = Path(str(p) + ".b64")
    out = tmp / ("v-" + p.parent.name + "-" + p.name)
    out.write_bytes(base64.b64decode(b.read_text()))
    return out


def tree_hashes(root):
    root = Path(root)
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def fixture_tree():
    """The fixture folder, with any base64 copies (*.b64, used on GitHub) decoded to their real names."""
    src = TV / "fixtures/tree"
    if not any(src.rglob("*.b64")):
        return src
    out = tmp / "fixtures"
    for f in src.rglob("*"):
        if f.is_file():
            rel = f.relative_to(src); dst = out / (str(rel)[:-4] if f.suffix == ".b64" else rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(base64.b64decode(f.read_text()) if f.suffix == ".b64" else f.read_bytes())
    return out


try:
    fixtures = tree_hashes(fixture_tree())
    manifests = [(TV / "decode", m) for m in json.loads((TV / "decode/expected.json").read_text())]
    manifests.append((TV / "sealed", json.loads((TV / "sealed/expected.json").read_text())))
    for folder, m in manifests:
        arc, n = vec(folder / m["archive_file"]), m["archive_file"]
        pw = PW if m["sealed"] else None
        dp = DEMO if m.get("needs_dict") else None
        check("%-24s archive bytes match manifest" % n, sha(arc.read_bytes()) == m["archive_sha256"])
        out = tmp / ("o-" + n); rba2.unpack(arc, out, pw, dp)
        check("%-24s reference reader == fixtures" % n, tree_hashes(out) == fixtures)
        check("%-24s spec-only reader == fixtures" % n, mini.read(str(arc), pw, dp) == fixtures)

    ext = vec(TV / "decode/tree-external-dict.rba2")
    for label, dp in (("no dictionary", None), ("wrong dictionary", str(TV / "sealed/expected.json"))):
        try:
            rba2.unpack(ext, tmp / ("x-" + label.replace(" ", "")), None, dp); ref = False
        except Exception:
            ref = True
        try:
            mini.read(str(ext), None, dp); spec = False
        except BaseException:
            spec = True
        check("refuse external-dict archive with %s" % label, ref and spec)

    for name, why in json.loads((TV / "negative/README.json").read_text())["vectors"].items():
        arc, pw = vec(TV / "negative" / name), (PW if name.startswith("sealed") else None)
        dest = tmp / ("n-" + name) / "a" / "b"; dest.mkdir(parents=True)
        try:
            rba2.unpack(arc, dest, pw); ref = False
        except Exception:
            ref = True
        try:
            mini.read(str(arc), pw); spec = False
        except BaseException:
            spec = True
        written = {p.relative_to(dest).as_posix(): sha(p.read_bytes()) for p in dest.rglob("*") if p.is_file()}
        outside = [p for p in (tmp / ("n-" + name)).rglob("*") if p.is_file() and dest not in p.parents]
        clean = all(fixtures.get(k) == v for k, v in written.items()) and len(written) < len(fixtures)
        check("refuse %-26s (%s)" % (name, why), ref and spec and clean and not outside)

    d = rbsd3.load(DEMO); sv = json.loads((TV / "shorthand/vectors.json").read_text())
    check("shorthand: %d cases exact both ways" % len(sv["cases"]),
          all(rbsd3.shorten(c["input"], d) == c["shorthand"] and rbsd3.expand(c["shorthand"], d) == c["input"] for c in sv["cases"]))

    check("random access: one file from the sealed archive",
          rba2.extract_one(vec(TV / "sealed/tree.sealed.rba2"), "src/long.py", PW) == (fixture_tree() / "src/long.py").read_bytes())
    try:
        rba2.unpack(vec(TV / "sealed/tree.sealed.rba2"), tmp / "wrong", "not the passphrase"); ok = False
    except rba2.RBAError:
        ok = not (tmp / "wrong").exists() or not any((tmp / "wrong").rglob("*"))
    check("wrong passphrase refused before any write", ok)

    u = tmp / "u"; u.mkdir()
    (u / "m.txt").write_text("café — 日本語 — Ωμέγα — 🜚🜚🜚 — ✓✓✓ class Widget: return value " * 40, encoding="utf-8")
    (u / "dup.txt").write_bytes((u / "m.txt").read_bytes())
    (u / "bin.dat").write_bytes(os.urandom(5000))
    for dict_mode in ("none", "embed", "external"):
        for cs in (16, 1000, rba2.DEFAULT_CHUNK):
            for pw in (None, PW):
                a = tmp / ("u-%s-%d-%s.rba2" % (dict_mode, cs, bool(pw)))
                r = rba2.pack(u, a, None if dict_mode == "none" else DEMO, chunk_size=cs, seal_pass=pw,
                              external=dict_mode == "external")
                o = tmp / (a.name + ".out"); rba2.unpack(a, o, pw, DEMO if dict_mode == "external" else None)
                check("round-trip dict=%-8s chunk=%-8d sealed=%-5s" % (dict_mode, cs, bool(pw)),
                      tree_hashes(u) == tree_hashes(o) and r["dedup_saved_bytes"] > 0)
    try:
        os.symlink("/etc", u / "link"); (u / "sub").mkdir(); os.symlink("/etc/hosts", u / "sub" / "hosts")
        rba2.pack(u, tmp / "s.rba2"); rba2.unpack(tmp / "s.rba2", tmp / "s.out")
        check("symlinks not followed or stored", not (tmp / "s.out/link").exists() and not (tmp / "s.out/sub/hosts").exists())
    except (OSError, NotImplementedError):
        print("SKIP  symlink test (not supported on this filesystem)")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
