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
    try:
        tnwg._run(["derive", "--network", "mainnet", "--accept-unaudited"], stdin); MNB = True
    except tnwg.TnwgError as e:
        MNB = e.code != "testnet-only"
    print("key tool:", "MAINNET PREVIEW" if MNB else "released (Testnet only)")
    refuses("Mainnet without --accept-unaudited refused", "mainnet-needs-ack" if MNB else "testnet-only", lambda: tnwg._run(["derive", "--network", "mainnet"], stdin))
    if not MNB:
        refuses("released tool: Mainnet refused even with --accept-unaudited", "testnet-only",
                lambda: tnwg._run(["derive", "--network", "mainnet", "--accept-unaudited"], stdin))
    refuses("a misspelt network is refused, not guessed", "bad-network", lambda: tnwg._run(["derive", "--network", "main"], stdin))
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

# 0.4.0: 1 of 1 (no split) from the command line; 1 of 3 is still refused
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "new", "--out", str(td / "one"), "--sections", "1", "--need", "1", "--dice", "3 1 4 1 5"],
                       capture_output=True, text=True)
    one_pub = load(td / "one" / "tnwg.public.json") if r.returncode == 0 else {}
    check("CLI: 1 of 1 makes a public file and exactly one section", r.returncode == 0 and one_pub.get("need") == 1 and one_pub.get("total") == 1
          and sorted(p.name for p in (td / "one").iterdir()) == ["tnwg.public.json", "tnwg.section-1.json"])
    check("CLI: a 1-of-1 wallet rebuilds from its one section", r.returncode == 0 and
          tnwg.rebuild(str(td / "one" / "tnwg.public.json"), [str(td / "one" / "tnwg.section-1.json")])[0]["ufvk"] == one_pub["ufvk"])
    check("CLI: the public file names this version", one_pub.get("tool", "").startswith("chlohen-tnwg 0.4.6"))
    refuses("CLI: 1 of 3 is refused (three full copies)", "bad-arg", lambda: tnwg.new(str(td / "x13"), total=3, need=1))

# 0.3.0: a group ceremony from the command line (three people, three reveal files)
with tempfile.TemporaryDirectory() as td:
    td = Path(td); codes = []
    for i, args in enumerate((["--dice", "3 6 1 4"], ["--coins", "H T T H"], ["--dice", "6 6 2"])):
        r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "ceremony", "part", "--out", str(td / ("r%d" % i)), "--name", "P%d" % i] + args,
                           capture_output=True, text=True)
        codes.append(json.loads(r.stdout)["commit_code"]); codes.append((td / ("r%d" % i)).read_text().strip())
    check("a reveal file is private (mode 600)", oct(os.stat(td / "r0").st_mode & 0o777) == "0o600")
    check("codes look like TNWG-C1/TNWG-R1", codes[0].startswith("TNWG-C1:") and codes[1].startswith("TNWG-R1:") and codes[0].endswith(":P0"))
    (td / "codes.txt").write_text("\n".join(codes))
    r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "ceremony", "new", "--out", str(td / "w"), "--codes", str(td / "codes.txt")],
                       capture_output=True, text=True)
    out = json.loads(r.stdout) if r.returncode == 0 else {}
    cpub = load(td / "w" / "tnwg.public.json") if out else {}
    check("ceremony new makes a wallet from 3 people's codes", out.get("people") == 3 and cpub["randomness"]["source"] == "ceremony")
    check("the public file holds the commits only", sorted(c.split(":")[1] for c in codes[0::2]) == cpub["randomness"]["commits"]
          and not any(c.split(":")[1] in json.dumps(cpub) for c in codes[1::2]))
    secs = sorted(str(p) for p in (td / "w").glob("tnwg.section-*.json"))
    check("its sections rebuild it", tnwg.rebuild(str(td / "w" / "tnwg.public.json"), secs[:2])[0]["ufvk"] == cpub["ufvk"])
    (td / "few.txt").write_text("\n".join(codes[:5]))
    refuses("a missing reveal is refused", "bad-ceremony", lambda: tnwg.new(str(td / "w2"), ceremony=tnwg.read_codes((td / "few.txt").read_text())))
    bad = codes[:5] + ["TNWG-R1:" + ("00" * 32)]
    refuses("a changed reveal is refused", "bad-ceremony", lambda: tnwg.new(str(td / "w3"), ceremony=tnwg.read_codes("\n".join(bad))))

# ---------- Mainnet (0.3.5) ----------
ZP = "busy bleak couch dolphin pause brand another arrange craft actor judge core found issue skin zoo puzzle science employ say flag pond connect kidney"
if not MNB:
    with tempfile.TemporaryDirectory() as md:
        md = Path(md) / "domain-maintenance"   # a folder name with "main" in it must work
        refuses("released: a Mainnet wallet is refused even with the acknowledgement", "testnet-only",
                lambda: tnwg.new(str(md / "m1"), phrase=ZP, network="mainnet", accept_unaudited=True))
        check("released: nothing is written when Mainnet is refused", not (md / "m1" / "tnwg.public.json").exists())
        tp, tf, tpub = tnwg.new(str(md / "t1"), phrase=ZP)
        check("released: a folder named domain-maintenance works", tpub["network"] == "testnet" and tpub["transparent_index0"] == "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY")
else:
    with tempfile.TemporaryDirectory() as md:
        md = Path(md) / "domain-maintenance"   # a folder name with "main" in it must work
        refuses("Mainnet wallet without the acknowledgement is refused", "mainnet-needs-ack",
                lambda: tnwg.new(str(md / "m0"), network="mainnet"))
        check("nothing is written when Mainnet is refused", not (md / "m0" / "tnwg.public.json").exists())
        pub_path, files, mpub = tnwg.new(str(md / "m1"), phrase=ZP, network="mainnet", accept_unaudited=True)
        a0 = mpub["addresses"][0]
        check("Mainnet: u1 / t1 addresses, coin type 133, files say mainnet",
              a0["unified"].startswith("u1") and a0["transparent"].startswith("t1") and mpub["coin_type"] == 133
              and mpub["network"] == "mainnet" and all(load(f)["network"] == "mainnet" for f in files))
        # independent BIP 44 derivation (bip_utils), m/44'/133'/0'/0/i
        check("Mainnet transparent addresses match BIP 44 at index 0 and at the unified address's index (3)",
              mpub["transparent_index0"] == "t1NsgQNrmE6CoJGcqKoXspYdLGze8PA4hp9" and a0["index"] == 3
              and a0["transparent"] == "t1VYaUd1xTEk2zXqF7yoqacEWh1njz388Fa")
        check("Mainnet wallet rebuilds from 2 sections", tnwg.rebuild(pub_path, files[:2])[0]["ufvk"] == mpub["ufvk"])
        r = subprocess.run([sys.executable, str(HERE / "tnwg.py"), "derive", pub_path] + files[1:], capture_output=True, text=True)
        check("tnwg.py derive gives the Mainnet keys back", r.returncode == 0 and json.loads(r.stdout)["ufvk"] == mpub["ufvk"]
              and json.loads(r.stdout)["network"] == "mainnet")
        tpub, tfiles, _ = tnwg.new(str(md / "t1"), phrase=ZP)
        check("the same phrase on Testnet gives different keys, same fingerprint",
              load(tpub)["ufvk"] != mpub["ufvk"] and load(tpub)["seed_fingerprint"] == mpub["seed_fingerprint"])
        refuses("a Testnet section with a Mainnet public file is refused", "wrong-network", lambda: tnwg.rebuild(pub_path, [files[0], tfiles[1]]))
        refuses("a Mainnet section with a Testnet public file is refused", "wrong-network", lambda: tnwg.rebuild(tpub, [tfiles[0], files[1]]))
        forged = load(files[0]); forged["network"] = "testnet"; (md / "forged.json").write_text(json.dumps(forged))
        refuses("relabelling a Mainnet section as Testnet does not get past its public file", "wrong-network",
                lambda: tnwg.rebuild(pub_path, [str(md / "forged.json"), files[1]]))
print("%d passed, %d failed" % (ok, fails))
sys.exit(1 if fails else 0)
