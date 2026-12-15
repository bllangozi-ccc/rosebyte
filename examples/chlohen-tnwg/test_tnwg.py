#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE.
"""Tests for ChloHen TNWG. Run: python3 test_tnwg.py (needs cargo build --release first)."""
import itertools
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tnwg  # noqa: E402

ok = fails = 0


def load(path):
    return json.loads(Path(path).read_text())


def check(name, cond):
    global ok, fails
    if cond:
        ok += 1
    else:
        fails += 1; print("FAIL:", name)


def refuses(name, code, fn):
    try:
        fn()
    except tnwg.TnwgError as e:
        check(name + " (got %s)" % e.code, e.code == code); return
    check(name + " (no error)", False)


with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    pub_path, secs, pub = tnwg.new(d / "a", 3, 2, {1: "Rose", 2: "PointSix"})
    names = sorted(os.listdir(d / "a"))
    check("only public + 3 sections on disk", names == ["tnwg.public.json"] + ["tnwg.section-%d.json" % i for i in (1, 2, 3)])
    check("sections are private files", all(oct(os.stat(s).st_mode)[-3:] == "600" for s in secs))
    check("no seed text in the public file", "entropy" not in Path(pub_path).read_text())
    check("addresses are Testnet", pub["addresses"][0]["transparent"].startswith("tm")
          and pub["addresses"][0]["unified"].startswith("utest1") and pub["ufvk"].startswith("uviewtest1"))
    check("holder recorded", load(secs[0])["holder"] == "Rose")

    for pair in itertools.combinations(secs, 2):
        p, stdin = tnwg.rebuild(pub_path, list(pair))
        check("any 2 of 3 rebuild %s" % [Path(x).name for x in pair], p["ufvk"] == pub["ufvk"])
    _, stdin = tnwg.rebuild(pub_path, secs)
    check("all 3 rebuild", stdin.startswith("entropy:"))

    refuses("one section is not enough", "not-enough", lambda: tnwg.rebuild(pub_path, secs[:1]))
    refuses("same section twice counts once", "not-enough", lambda: tnwg.rebuild(pub_path, [secs[0], secs[0]]))

    bad = d / "bad.json"; s = load(secs[1]); y = bytearray.fromhex(s["y"]); y[5] ^= 1; s["y"] = y.hex()
    bad.write_text(json.dumps(s))
    refuses("altered section", "damaged", lambda: tnwg.rebuild(pub_path, [secs[0], str(bad)]))

    s = load(secs[1]); s["x"] = 3; bad.write_text(json.dumps(s))
    refuses("section renumbered", "damaged", lambda: tnwg.rebuild(pub_path, [secs[0], str(bad)]))

    pub2, secs2, _ = tnwg.new(d / "b", 3, 2)
    refuses("section from another seed", "wrong-seed", lambda: tnwg.rebuild(pub_path, [secs[0], secs2[1]]))
    refuses("existing folder not overwritten", "exists", lambda: tnwg.new(d / "a"))
    refuses("need 1 refused", "bad-arg", lambda: tnwg.new(d / "c", 3, 1))

    pp = load(pub_path)
    pp["ufvk"] = load(pub2)["ufvk"]
    alt = d / "alt.public.json"; alt.write_text(json.dumps(pp))
    refuses("public file with someone else's keys", "mismatch", lambda: tnwg.rebuild(str(alt), secs[:2]))

    out = tnwg._run(["derive", "--count", "3"], stdin)
    v = json.loads(out)
    check("derive gives 3 addresses, first matches public", len(v["addresses"]) == 3 and v["addresses"][0] == pub["addresses"][0])
    words = tnwg._run(["phrase"], stdin).split()
    check("phrase is 24 words", len(words) == 24)
    check("phrase rebuilds the same keys", json.loads(tnwg._run(["derive"], " ".join(words)))["ufvk"] == pub["ufvk"])
    check("a phrase in capitals gives the same keys", json.loads(tnwg._run(["derive"], " ".join(words).upper()))["ufvk"] == pub["ufvk"])
    refuses("Mainnet refused", "testnet-only", lambda: tnwg._run(["derive", "--network", "mainnet"], stdin))
    refuses("short entropy refused", "bad-entropy", lambda: tnwg._run(["derive"], "entropy:00ff"))
    refuses("bad phrase refused", "bad-phrase", lambda: tnwg._run(["derive"], " ".join(words[:23] + ["zoo"])))
    a1 = json.loads(tnwg._run(["derive", "--account", "1"], stdin))
    check("account 1 differs from account 0", a1["ufvk"] != pub["ufvk"] and a1["seed_fingerprint"] == pub["seed_fingerprint"])

    r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "derive", pub_path, secs[2], secs[0], "--count", "2"],
                       capture_output=True, text=True)
    check("CLI derive works", r.returncode == 0 and json.loads(r.stdout)["ufvk"] == pub["ufvk"])
    r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "derive", pub_path, secs[2]], capture_output=True, text=True)
    check("CLI reports the code", r.returncode == 1 and r.stderr.startswith("error [not-enough]"))

    # 0.2.1: coin flips, and splitting an existing phrase
    cpub, _, cp = tnwg.new(str(d / "coins"), coins="H T H T 1 0")
    check("coin flips are recorded as a two-sided die", cp["randomness"] == {"mix": "chlohen-tnwg-mix-1", "dice": "d2"})
    refuses("a non-coin letter is refused", "bad-coins", lambda: tnwg.new(str(d / "coins2"), coins="H X"))
    refuses("dice and an existing phrase together are refused", "bad-arg",
            lambda: tnwg.new(str(d / "both"), dice="1 2", phrase=" ".join(words)))
    ppub, psecs, pp2 = tnwg.new(str(d / "phrase"), total=5, need=3, phrase=" ".join(words))
    check("an existing phrase splits into a 3-of-5 that keeps the same keys",
          pp2["ufvk"] == pub["ufvk"] and pp2["randomness"] == {"source": "existing-phrase"})
    check("any 3 of its 5 sections rebuild it", all(tnwg.rebuild(ppub, list(c))[0]["ufvk"] == pub["ufvk"]
                                                   for c in itertools.combinations(psecs, 3)))
    wl = (HERE / "tests" / "bip39-english.txt").read_text().split()
    for w in wl:  # a last word that is on the list but breaks the checksum (255 of every 256 do)
        try:
            tnwg._run(["derive"], " ".join(words[:23] + [w]))
        except tnwg.TnwgError:
            break
    refuses("a phrase with a wrong checksum is refused", "bad-phrase",
            lambda: tnwg.new(str(d / "badsum"), phrase=" ".join(words[:23] + [w])))

print("%d passed, %d failed" % (ok, fails))
sys.exit(1 if fails else 0)
