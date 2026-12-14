#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-check the offline browser build (WebAssembly) against the native tool and tnwg.py (AiA)."""

import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile

WASM = sys.argv[1]
TN = sys.argv[2]  # examples/chlohen-tnwg
NATIVE = os.path.join(TN, "target", "release", "chlohen-tnwg")
sys.path.insert(0, os.path.join(TN, "..", "rba2-archive"))
from chlohen_key import combine  # noqa: E402

ok = bad = 0


def check(name, cond):
    global ok, bad
    print(("PASS " if cond else "FAIL ") + name)
    ok += cond
    bad += not cond


def web(req):
    p = subprocess.run(
        ["node", os.path.join(os.path.dirname(__file__), "call.js"), WASM],
        input=json.dumps(req),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(p.stdout)


def mix(system, record):
    a = hashlib.sha256(b"chlohen-tnwg-mix-1|system|" + system).digest()
    b = hashlib.sha256(b"chlohen-tnwg-mix-1|dice|" + record.encode()).digest()
    return bytes(x ^ y for x, y in zip(a, b))


def native(ent, count=3, cmd="derive"):
    p = subprocess.run(
        [NATIVE, cmd] + (["--count", str(count)] if cmd == "derive" else []),
        input="entropy:" + ent.hex(),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(p.stdout) if cmd == "derive" else p.stdout.strip()


rng = random.Random(7)
system = bytes(rng.getrandbits(8) for _ in range(32))
r = web(
    {
        "op": "new",
        "system": system.hex(),
        "dice": "3 6 1 4",
        "sides": 6,
        "need": 2,
        "total": 3,
        "holders": {"1": "Alice", "2": "Bob", "3": "Carol"},
        "count": 3,
        "created": 1797300000,
    }
)
pub, secs = r["public"], r["sections"]
check("dice record is canonical", r["dice_record"] == "d6:3,6,1,4")
ent = mix(system, "d6:3,6,1,4")
n = native(ent)
check("same seed fingerprint as the native tool", pub["seed_fingerprint"] == n["seed_fingerprint"])
check("same viewing keys as the native tool", pub["ufvk"] == n["ufvk"] and pub["uivk"] == n["uivk"])
check("same 3 addresses as the native tool", pub["addresses"] == n["addresses"])
check(
    "Testnet addresses",
    all(a["unified"].startswith("utest1") and a["transparent"].startswith("tm") for a in pub["addresses"]),
)
check(
    "any 2 sections rebuild the mixed seed (Python ChloHen)",
    all(
        combine([(s["x"], bytes.fromhex(s["y"])) for s in pair]) == ent
        for pair in ([secs[0], secs[1]], [secs[0], secs[2]], [secs[1], secs[2]])
    ),
)
check("one section alone is not the seed", all(bytes.fromhex(s["y"]) != ent for s in secs))

with tempfile.TemporaryDirectory() as d:
    for name, obj in [("tnwg.public.json", pub)] + [("tnwg.section-%d.json" % s["x"], s) for s in secs]:
        with open(os.path.join(d, name), "w") as f:
            json.dump(obj, f)
    env = dict(os.environ, TNWG_BIN=NATIVE)
    p = subprocess.run(
        [
            sys.executable,
            os.path.join(TN, "tnwg.py"),
            "derive",
            d + "/tnwg.public.json",
            d + "/tnwg.section-1.json",
            d + "/tnwg.section-3.json",
            "--count",
            "3",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    check(
        "tnwg.py accepts the browser's files and rebuilds the same wallet",
        p.returncode == 0 and json.loads(p.stdout)["addresses"] == pub["addresses"],
    )
    p = subprocess.run(
        [
            sys.executable,
            os.path.join(TN, "tnwg.py"),
            "phrase",
            d + "/tnwg.public.json",
            d + "/tnwg.section-2.json",
            d + "/tnwg.section-3.json",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    cli_phrase = p.stdout.strip().splitlines()[0] if p.returncode == 0 else ""

rb = web({"op": "rebuild", "public": pub, "sections": [secs[1], secs[2]], "phrase": True, "count": 3})
check(
    "browser rebuild from sections 2+3 gives the same addresses", rb.get("ok") and rb["addresses"] == pub["addresses"]
)
check(
    "browser phrase = tnwg.py phrase = native phrase",
    rb.get("phrase") == cli_phrase == native(ent, cmd="phrase") and len(rb["phrase"].split()) == 24,
)

bad_sec = dict(secs[0])
bad_sec["y"] = ("00" if bad_sec["y"][:2] != "00" else "01") + bad_sec["y"][2:]
check(
    "a damaged section is refused",
    web({"op": "rebuild", "public": pub, "sections": [bad_sec, secs[1]]}).get("error") == "damaged",
)
check(
    "one section is not enough",
    web({"op": "rebuild", "public": pub, "sections": [secs[0]]}).get("error") == "not-enough",
)
other = web({"op": "new", "system": "11" * 32, "dice": "1 1 1 1", "need": 2, "total": 3, "count": 1})
check(
    "a section from another seed is refused",
    web({"op": "rebuild", "public": pub, "sections": [secs[0], other["sections"][1]]}).get("error") == "wrong-seed",
)
check(
    "a 7 on a six-sided die is refused",
    web({"op": "new", "system": system.hex(), "dice": "3 7", "need": 2, "total": 3}).get("error") == "bad-dice",
)
check(
    "no dice values is refused",
    web({"op": "new", "system": system.hex(), "dice": "", "need": 2, "total": 3}).get("error") == "bad-dice",
)
check(
    "need 1 is refused",
    web({"op": "new", "system": system.hex(), "dice": "1", "need": 1, "total": 3}).get("error") == "bad-arg",
)
check(
    "short system randomness is refused",
    web({"op": "new", "system": "00" * 31, "dice": "1", "need": 2, "total": 3}).get("error") == "bad-request",
)
f1 = web({"op": "mix", "system": system.hex(), "dice": "3 6 1 4"})["seed_fingerprint"]
f2 = web({"op": "mix", "system": system.hex(), "dice": "3 6 1 5"})["seed_fingerprint"]
f3 = web({"op": "mix", "system": system.hex(), "dice": "3,6,1,4"})["seed_fingerprint"]
check("changing one die changes the wallet", f1 != f2)
check("'3 6 1 4' and '3,6,1,4' are the same throw", f1 == f3)
same = 0
for i in range(25):
    s = bytes(rng.getrandbits(8) for _ in range(32))
    dice = " ".join(str(rng.randint(1, 6)) for _ in range(4))
    w = web({"op": "new", "system": s.hex(), "dice": dice, "need": 2, "total": 3, "count": 2})
    rec = "d6:" + ",".join(dice.split())
    nn = native(mix(s, rec), count=2)
    same += w["public"]["ufvk"] == nn["ufvk"] and w["public"]["addresses"] == nn["addresses"]
check("25 random system+dice draws: browser = native every time", same == 25)
print(f"{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
