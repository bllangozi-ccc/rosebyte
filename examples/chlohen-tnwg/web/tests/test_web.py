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
sys.path.insert(0, next((d for d in (os.path.join(TN, "lib"), os.path.join(TN, "..", "rba2-archive")) if os.path.exists(os.path.join(d, "chlohen_key.py"))), os.path.join(TN, "lib")))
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
    "need 1 of 3 is refused (it would make three full copies)",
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
# 0.2.1: the mix shown in full, coin flips, the seed-phrase box, and splitting an existing phrase
m = web({"op": "mix", "system": system.hex(), "dice": "3 6 1 4", "reveal": True})
check("revealed system hash = SHA-256(label|system)",
      m["system_hash"] == hashlib.sha256(b"chlohen-tnwg-mix-1|system|" + system).hexdigest())
check("revealed dice hash = SHA-256(label|record)",
      m["dice_hash"] == hashlib.sha256(b"chlohen-tnwg-mix-1|dice|d6:3,6,1,4").hexdigest())
check("revealed entropy = their XOR = the wallet's seed", m["entropy"] == mix(system, "d6:3,6,1,4").hex())
check("the mix is not revealed unless asked", "entropy" not in web({"op": "mix", "system": system.hex(), "dice": "1"}))
c1 = web({"op": "mix", "system": system.hex(), "coins": "H T T H"})
c2 = web({"op": "mix", "system": system.hex(), "coins": "1 0 0 1"})
c3 = web({"op": "mix", "system": system.hex(), "dice": "1 2 2 1", "sides": 2})
check("coins H T T H = bits 1 0 0 1 = record d2:1,2,2,1", c1["dice_record"] == c2["dice_record"] == "d2:1,2,2,1"
      and c1["seed_fingerprint"] == c2["seed_fingerprint"] == c3["seed_fingerprint"])
check("a coin letter other than H/T is refused", web({"op": "mix", "system": system.hex(), "coins": "H Q"}).get("error") == "bad-coins")
wc = web({"op": "new", "system": system.hex(), "coins": "H T T H", "need": 2, "total": 3, "count": 2})
check("coin wallet = native wallet from the same mix", wc["public"]["ufvk"] == native(mix(system, "d2:1,2,2,1"), count=2)["ufvk"]
      and wc["public"]["randomness"]["dice"] == "d2")
words = cli_phrase.split()
pc = web({"op": "phrase_check", "phrase": cli_phrase, "count": 3})
check("a valid phrase is accepted and gives the wallet's addresses", pc["valid"] and pc["addresses"] == pub["addresses"])
check("the phrase check returns no seed, entropy or phrase field", not ({"entropy", "phrase", "seed"} & set(pc)))
pu = web({"op": "phrase_check", "phrase": " ".join(words[:23] + ["qwerty"])})
check("an unknown word is pointed out", not pu["valid"] and pu["words"][23]["ok"] is False and "not on the BIP 39 list" in pu["message"])
wl = web({"op": "wordlist"})["words"]
check("word list is the 2048 BIP 39 English words",
      wl == open(os.path.join(TN, "tests", "bip39-english.txt")).read().split())
for w in wl:  # a last word on the list that breaks the checksum
    if not web({"op": "phrase_check", "phrase": " ".join(words[:23] + [w])})["valid"]:
        break
pk = web({"op": "phrase_check", "phrase": " ".join(words[:23] + [w])})
check("a wrong checksum is explained", not pk["valid"] and "checksum" in pk["message"])
check("23 words are counted", "23 of 24" in web({"op": "phrase_check", "phrase": " ".join(words[:23])})["message"])
wp = web({"op": "new", "phrase": cli_phrase, "need": 3, "total": 5, "count": 3})
check("an existing phrase splits 3-of-5 and keeps its keys", wp["public"]["ufvk"] == pub["ufvk"]
      and wp["public"]["randomness"] == {"source": "existing-phrase"} and len(wp["sections"]) == 5)
check("any 3 of the 5 rebuild it", web({"op": "rebuild", "public": wp["public"], "sections": wp["sections"][2:5]}).get("ok"))
check("a phrase with dice is refused", web({"op": "new", "phrase": cli_phrase, "dice": "1", "need": 2, "total": 3}).get("error") == "bad-request")
pu2 = web({"op": "phrase_check", "phrase": "  " + cli_phrase.upper().replace(" ", "   ") + "\n", "count": 3})
check("capitals and extra spaces are read as the same phrase", pu2["valid"] and pu2["addresses"] == pub["addresses"])
p12 = web({"op": "phrase_check", "phrase": "abandon " * 11 + "about"})
check("a valid 12-word phrase is explained, not just counted", not p12["valid"] and "only splits 24-word" in p12["message"])
# ---- 0.3.0: group ceremony (chlohen-tnwg-ceremony-1) ----
sys.path.insert(0, TN)
import tnwg as T  # noqa: E402

L = "chlohen-tnwg-ceremony-1"
people = [(bytes(rng.getrandbits(8) for _ in range(32)), t) for t in ({"dice": "3 6 1 4 2"}, {"coins": "H T T H H"}, {"dice": "6 6 1"})]
parts = [web(dict({"op": "ceremony_part", "system": sysb.hex()}, **t)) for sysb, t in people]
recs = ["d6:3,6,1,4,2", "d2:1,2,2,1,1", "d6:6,6,1"]
check("each part's record is canonical", [p["record"] for p in parts] == recs)
check("contribution = SHA-256(label|part|device|record) (Python)",
      all(p["contribution"] == hashlib.sha256((L + "|part|").encode() + sb + b"|" + r.encode()).hexdigest() for p, (sb, _), r in zip(parts, people, recs)))
check("commit = SHA-256(label|commit|contribution)",
      all(p["commit"] == hashlib.sha256((L + "|commit|").encode() + bytes.fromhex(p["contribution"])).hexdigest() for p in parts))
C = [p["commit"] for p in parts]; R = [p["contribution"] for p in parts]
ent = T.ceremony_seed([(bytes.fromhex(h), bytes.fromhex(c)) for h, c in zip(C, R)])
cc = web({"op": "ceremony_check", "commits": C, "reveals": list(reversed(R))})
check("all codes check out, in any order", cc["ok"] and cc["people"] == 3)
wc = web({"op": "new", "ceremony": {"commits": C, "reveals": R[::-1]}, "need": 2, "total": 3, "count": 2})
nat = native(ent, count=2)
check("ceremony wallet = native wallet from the Python ceremony seed", wc["public"]["ufvk"] == nat["ufvk"] and wc["public"]["addresses"] == nat["addresses"])
check("the public file records the commit codes only, never a contribution",
      wc["public"]["randomness"]["commits"] == sorted(C) and not any(c in json.dumps(wc["public"]) for c in R))
check("2 of the 3 ceremony sections rebuild it", web({"op": "rebuild", "public": wc["public"], "sections": wc["sections"][:2]}).get("ok"))
part = web({"op": "ceremony_check", "commits": C, "reveals": R[:2]})
check("a missing reveal is counted, not accepted", not part["ok"] and part["missing"] == [C[2]] and "2 of 3" in part["message"])
bad_r = R[:2] + [("00" if R[2][:2] != "00" else "11") + R[2][2:]]
br = web({"op": "ceremony_check", "commits": C, "reveals": bad_r})
check("a changed reveal is refused", not br["ok"] and br["stray"] == 1 and "match" in br["message"])
check("a changed reveal cannot make a wallet", web({"op": "new", "ceremony": {"commits": C, "reveals": bad_r}, "need": 2, "total": 3}).get("error") == "bad-ceremony")
dup = web({"op": "ceremony_check", "commits": [C[0], C[0], C[1]], "reveals": [R[0], R[0], R[1]]})
check("a copied commit code is refused (it could cancel someone out)", not dup["ok"] and "twice" in dup["message"])
check("one person alone is not a ceremony", "at least 2" in web({"op": "ceremony_check", "commits": C[:1], "reveals": R[:1]})["message"])
fps = set()
for k in range(3):   # change any one person's throws and the seed changes
    t = dict(people[k][1]); key = "dice" if "dice" in t else "coins"
    t[key] = t[key].replace("3", "5", 1) if key == "dice" and "3" in t[key] else (t[key] + " 1" if key == "dice" else t[key] + " T")
    pk = web(dict({"op": "ceremony_part", "system": people[k][0].hex()}, **t))
    C2, R2 = list(C), list(R); C2[k], R2[k] = pk["commit"], pk["contribution"]
    fps.add(web({"op": "ceremony_check", "commits": C2, "reveals": R2})["seed_fingerprint"])
check("changing any one person's part changes the seed", len(fps) == 3 and cc["seed_fingerprint"] not in fps)
check("a ceremony and dice together are refused",
      web({"op": "new", "ceremony": {"commits": C, "reveals": R}, "dice": "1", "need": 2, "total": 3}).get("error") == "bad-request")

# ---- 0.3.0: the randomness check ----
def reports(seqs, sides):
    return web([{"op": "throws_report", "values": v, "sides": sides} for v in seqs])
fair_d = [[rng.randint(1, 6) for _ in range(rng.choice([20, 40, 100, 300]))] for _ in range(1500)]
fair_c = [[rng.randint(1, 2) for _ in range(rng.choice([20, 64, 256]))] for _ in range(1500)]
fd = sum(1 for r in reports(fair_d, 6) if r["warnings"]); fc = sum(1 for r in reports(fair_c, 2) if r["warnings"])
print("   false alarms on fair throws: dice %d/1500, coins %d/1500" % (fd, fc))
check("real dice almost never trigger a warning (under 0.5%)", fd < 8)
check("real coins almost never trigger a warning (under 0.5%)", fc < 8)
human = {
    "no repeats (people avoid them)": ([(i * 5 + (i // 6)) % 6 + 1 for i in range(100)], 6),
    "counting up 1 2 3 4 5 6": ([i % 6 + 1 for i in range(60)], 6),
    "counting down": ([6 - i % 6 for i in range(60)], 6),
    "mostly 6s": ([6] * 40 + [rng.randint(1, 5) for _ in range(40)], 6),
    "a long run": ([rng.randint(1, 6) for _ in range(40)] + [4] * 9 + [rng.randint(1, 6) for _ in range(40)], 6),
    "coins strictly alternating": ([1, 2] * 40, 2),
    "coins mostly heads": ([1] * 60 + [2] * 20, 2),
}
hr = reports([v for v, _ in human.values()][:5], 6) + reports([v for v, _ in human.values()][5:], 2)
for (name, _), r in zip(human.items(), hr):
    check("made-up throws flagged: " + name, bool(r["warnings"]))
print("   e.g.", hr[0]["warnings"][0])
check("fewer than 20 throws are not judged", web({"op": "throws_report", "values": [1, 2, 3], "sides": 6})["tests"] == 0)

# ---------- networks (0.3.5) ----------
ZP = "busy bleak couch dolphin pause brand another arrange craft actor judge core found issue skin zoo puzzle science employ say flag pond connect kidney"
# 0.4.0: 1 of 1, no split (allowed, not recommended)
w11 = web({"op": "new", "system": system.hex(), "dice": "3 1 4 1 5", "need": 1, "total": 1, "count": 2})
check("1 of 1 (no split) makes one section and a public file saying 1 of 1",
      "error" not in w11 and len(w11["sections"]) == 1 and w11["public"]["need"] == 1 and w11["public"]["total"] == 1)
r11 = web({"op": "rebuild", "public": w11["public"], "sections": w11["sections"], "phrase": True, "count": 2})
check("1 of 1 rebuilds from its one section, to the same keys and a 24-word phrase",
      r11.get("ok") and r11["addresses"] == w11["public"]["addresses"] and len(r11.get("phrase", "").split()) == 24)
check("1 of 1 rebuild with no section is refused", web({"op": "rebuild", "public": w11["public"], "sections": []}).get("error") == "not-enough")
check("2 of 1 is refused", web({"op": "new", "system": system.hex(), "dice": "1", "need": 2, "total": 1}).get("error") == "bad-arg")
base = {"op": "new", "phrase": ZP, "coef": "33" * 32, "need": 2, "total": 3, "count": 4}
MNB = web(dict(base, network="mainnet", accept_unaudited=True)).get("error") != "testnet-only"
print("core:", "MAINNET PREVIEW" if MNB else "released (Testnet only)")
check("no network means Testnet", web(base)["public"]["network"] == "testnet")
if not MNB:
    check("released core: Mainnet refused even with the acknowledgement", web(dict(base, network="mainnet", accept_unaudited=True)).get("error") == "testnet-only")
    check("released core: no Mainnet address preview", "Testnet keys only" in web({"op": "phrase_check", "phrase": ZP, "network": "mainnet"})["message"])
    tw = web(base); tpp = tw["public"]
    check("released core: a public file relabelled mainnet is refused", web({"op": "rebuild", "public": dict(tpp, network="mainnet"), "sections": tw["sections"][:2], "network": "mainnet"}).get("error") in ("testnet-only", "bad-public"))
    check("Testnet BIP 44 m/44'/1'/0'/0/{0,5}", tpp["transparent_index0"] == "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY"
          and {a["index"]: a["transparent"] for a in tpp["addresses"]}.get(5) == "tmY4moPU2ZpdHWywzH6goneUX5wrqxxTFqB")
else:
    check("Mainnet without accept_unaudited is refused", web(dict(base, network="mainnet")).get("error") == "mainnet-needs-ack")
    check("accept_unaudited must be true, not just present", web(dict(base, network="mainnet", accept_unaudited="yes")).get("error") == "mainnet-needs-ack")
    check("an unknown network is refused", web(dict(base, network="Mainnet")).get("error") == "bad-network")
    mw = web(dict(base, network="mainnet", accept_unaudited=True)); mp = mw["public"]
    tw = web(base); tp = tw["public"]
    idx = {a["index"]: a["transparent"] for a in mp["addresses"]}
    check("Mainnet wallet: coin type 133, u1/t1, sections say mainnet", mp["coin_type"] == 133 and mp["network"] == "mainnet"
          and all(a["unified"].startswith("u1") for a in mp["addresses"]) and all(s["network"] == "mainnet" for s in mw["sections"]))
    check("Mainnet BIP 44 m/44'/133'/0'/0/{0,3} (independent bip_utils values)",
          mp["transparent_index0"] == "t1NsgQNrmE6CoJGcqKoXspYdLGze8PA4hp9" and idx.get(3) == "t1VYaUd1xTEk2zXqF7yoqacEWh1njz388Fa")
    check("Testnet BIP 44 m/44'/1'/0'/0/{0,5}", tp["transparent_index0"] == "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY"
          and {a["index"]: a["transparent"] for a in tp["addresses"]}.get(5) == "tmY4moPU2ZpdHWywzH6goneUX5wrqxxTFqB")
    rb = lambda pub, secs, **k: web(dict({"op": "rebuild", "public": pub, "sections": secs}, **k))
    check("Mainnet rebuild needs network mainnet in the request", rb(mp, mw["sections"][:2]).get("error") == "wrong-network"
          and rb(mp, mw["sections"][:2], network="mainnet").get("ok") is True)
    check("a Testnet section with a Mainnet public file is refused", rb(mp, [mw["sections"][0], tw["sections"][1]], network="mainnet").get("error") == "wrong-network")
    fake = dict(mp, network="testnet"); fsec = [dict(s, network="testnet") for s in mw["sections"][:2]]
    check("relabelling a whole Mainnet wallet as Testnet fails the key check", rb(fake, fsec).get("error") == "mismatch")
    check("Mainnet rebuild gives back the same keys", rb(mp, mw["sections"][1:], network="mainnet").get("transparent_index0") == mp["transparent_index0"])
    pc = web({"op": "phrase_check", "phrase": ZP, "network": "mainnet", "count": 1})
    check("phrase_check previews Mainnet addresses when asked", pc["valid"] and pc["addresses"][0]["unified"].startswith("u1"))
    check("phrase_check with a bad network says so", web({"op": "phrase_check", "phrase": ZP, "network": "x"})["valid"] is False)
check("16-sided spins are accepted, 17 refused", "error" not in web({"op": "mix", "system": "00" * 32, "dice": "16 1 9", "sides": 16})
      and web({"op": "mix", "system": "00" * 32, "dice": "17", "sides": 16}).get("error") == "bad-dice")
print(f"{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
