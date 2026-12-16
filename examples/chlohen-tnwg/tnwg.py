#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE.
"""ChloHen TNWG: Zcash wallet keys (Testnet by default) whose seed exists only as ChloHen sections.

  python3 tnwg.py new --out DIR [--sections 3] [--need 2] [--holder X=NAME ...] [--dice "3 6 1 4" | --coins "H T H"]
  python3 tnwg.py new --out DIR --phrase-stdin ...   (split an existing 24-word phrase instead of making a seed)
      Makes a new seed, splits it into sections (any NEED of them rebuild it), writes
      DIR/tnwg.public.json (viewing keys, addresses, section checks) and one file per section.
      The whole seed is never written to disk or shown.
  python3 tnwg.py ceremony part --dice "..." | --coins "..." [--name NAME] --out FILE
      One person's part of a group ceremony: prints a commit code to send now; FILE (private) keeps the reveal code.
  python3 tnwg.py ceremony new --out DIR --codes FILE [--sections 3] [--need 2] [--holder X=NAME ...]
      Makes the wallet from every person's commit and reveal codes (FILE: one TNWG-C1/TNWG-R1 code per line).
  python3 tnwg.py derive PUBLIC SECTION SECTION ... [--account N] [--count K]
      Rebuilds the seed in memory, checks it against the public file, prints viewing keys + addresses.
  python3 tnwg.py phrase PUBLIC SECTION SECTION ...
      Shows the 24 words, to import into a Testnet wallet. Only do this on a machine you trust.

Testnet by default. Mainnet keys need --network mainnet --accept-unaudited: TNWG is not independently audited.
The cryptography is the official Zcash key library (zcash_keys); ChloHen only splits the seed.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# chlohen_key.py: lib/ in the standalone repository, ../rba2-archive/ in the download zip and the RoseByte repository
sys.path.insert(0, str(next((d for d in (HERE / "lib", HERE.parent / "rba2-archive") if (d / "chlohen_key.py").exists()), HERE / "lib")))
from chlohen_key import split, combine  # noqa: E402  (GF(256) Shamir, as used by every ChloHen key)

PUBLIC_FMT, SECTION_FMT = "chlohen-tnwg-public-1", "chlohen-tnwg-section-1"


class TnwgError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg); self.code = code


def _bin():
    b = os.environ.get("TNWG_BIN") or str(HERE / "target" / "release" / "chlohen-tnwg")
    if not os.access(b, os.X_OK):
        raise TnwgError("no-tool", "build the generator first: cargo build --release (in %s)" % HERE)
    return b


def _run(args, stdin=None):
    p = subprocess.run([_bin()] + args, input=stdin, capture_output=True, text=True)
    if p.returncode:
        msg = p.stderr.strip()
        code = msg[msg.find("[") + 1:msg.find("]")] if msg.startswith("error [") else "tool"
        if msg.startswith("error ["):
            msg = msg[msg.find("]") + 1:].lstrip(": ")
        raise TnwgError(code, msg)
    return p.stdout


CEREMONY = "chlohen-tnwg-ceremony-1"


def dice_record(text, sides=6):
    vals = [int(v) for v in __import__("re").split(r"[^0-9]+", text) if v]
    if not vals or len(vals) > 1000 or any(v < 1 or v > sides for v in vals):
        raise TnwgError("bad-dice", "give 1 to 1000 values from 1 to %d" % sides)
    return "d%d:%s" % (sides, ",".join(map(str, vals)))


def coin_record(text):
    vals = []
    for ch in text:
        u = ch.upper()
        if u in "H1": vals.append("1")
        elif u in "T0": vals.append("2")
        elif ch.isalnum(): raise TnwgError("bad-coins", "'%s' is not a coin flip: use H or T (or 1 and 0)" % ch)
    if not vals or len(vals) > 1000:
        raise TnwgError("bad-coins", "give 1 to 1000 coin flips")
    return "d2:" + ",".join(vals)


def ceremony_part(system, record):
    c = hashlib.sha256((CEREMONY + "|part|").encode() + system + b"|" + record.encode()).digest()
    return c, ceremony_commit(c)


def ceremony_commit(c):
    return hashlib.sha256((CEREMONY + "|commit|").encode() + c).digest()


def ceremony_seed(pairs):
    """pairs: [(commit, contribution)]. The same rule as the page and the Rust core."""
    if not 2 <= len(pairs) <= 20:
        raise TnwgError("bad-ceremony", "a ceremony needs 2 to 20 people")
    pairs = sorted(pairs)
    if len({h for h, _ in pairs}) != len(pairs):
        raise TnwgError("bad-ceremony", "the same commit code appears twice")
    h = hashlib.sha256((CEREMONY + "|seed|").encode() + bytes([len(pairs)]))
    for k, c in pairs:
        if ceremony_commit(c) != k:
            raise TnwgError("bad-ceremony", "a reveal code does not match its commit code")
        h.update(c)
    return h.digest()


def read_codes(text):
    """TNWG-C1:<hex>[:name] and TNWG-R1:<hex>[:name] lines → (commits, reveals)."""
    commits, reveals = [], []
    for line in text.split():
        parts = line.strip().split(":")
        if len(parts) < 2 or parts[0] not in ("TNWG-C1", "TNWG-R1"):
            continue
        try:
            b = bytes.fromhex(parts[1])
            assert len(b) == 32
        except (ValueError, AssertionError):
            raise TnwgError("bad-code", "%s… is not a valid code" % line[:20])
        (commits if parts[0] == "TNWG-C1" else reveals).append(b)
    return commits, reveals


def commitment(fp, x, y):
    return hashlib.sha256(b"chlohen-tnwg-share-1|" + fp.encode() + b"|" + bytes([x]) + b"|" + y).hexdigest()


NETS = {"testnet": 1, "mainnet": 133}   # coin type per network


def new(out, total=3, need=2, holders=None, dice=None, sides=6, coins=None, phrase=None, ceremony=None,
        network="testnet", accept_unaudited=False):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    pub_path = out / "tnwg.public.json"
    if pub_path.exists():
        raise TnwgError("exists", "%s already exists; use a new folder" % pub_path)
    if not (2 <= need <= total <= 255 or need == total == 1):   # 1 of 1 = no split (allowed, not recommended); 1 of N would make N full copies
        raise TnwgError("bad-arg", "need 2 <= need <= sections <= 255, or 1 of 1 for no split")
    if network not in NETS:
        raise TnwgError("bad-network", 'the network is "testnet" or "mainnet"')
    if network == "mainnet" and not accept_unaudited:
        raise TnwgError("mainnet-needs-ack", "Mainnet keys need --accept-unaudited too: TNWG is not independently audited")
    # The Rust tool writes the fresh entropy to a private temp file; we read it, split it, wipe it.
    fd, tmp = tempfile.mkstemp(prefix=".tnwg-", dir=str(out)); os.close(fd); os.unlink(tmp)
    try:
        if ceremony is not None:
            if dice or coins or phrase is not None:
                raise TnwgError("bad-arg", "a ceremony is its own source: leave out --dice, --coins and the phrase")
            commits, reveals = ceremony
            pairs = []
            for c in reveals:
                h = ceremony_commit(c)
                if h not in commits:
                    raise TnwgError("bad-ceremony", "a reveal code matches no commit code")
                if h not in [k for k, _ in pairs]:
                    pairs.append((h, c))
            if len(pairs) != len(commits):
                raise TnwgError("bad-ceremony", "every commit code needs its matching reveal code")
            phrase = "entropy:" + ceremony_seed(pairs).hex()
        if phrase is not None and (dice or coins):
            raise TnwgError("bad-arg", "an existing phrase is split as it is: leave out --dice and --coins")
        args = ["new", "--out", tmp, "--network", network] + (["--accept-unaudited"] if network == "mainnet" else [])
        if dice:
            args += ["--dice", dice, "--sides", str(sides)]
        elif coins:
            args += ["--coins", coins]
        elif phrase is not None:
            args += ["--from-stdin"]
        info = json.loads(_run(args, phrase))
        with open(tmp) as f:
            ent = bytes.fromhex(f.read().strip().split(":", 1)[1])
    finally:
        if os.path.exists(tmp):
            with open(tmp, "r+b") as f:
                f.write(b"\0" * os.path.getsize(tmp)); f.flush(); os.fsync(f.fileno())
            os.unlink(tmp)
    fp = info["seed_fingerprint"]
    if info.get("network") != network or info.get("coin_type") != NETS[network]:
        raise TnwgError("mismatch", "the key tool made keys for the wrong network")
    shares = split(ent, total, need)
    del ent
    holders = holders or {}
    files = []
    for x, y in shares:
        sec = {"format": SECTION_FMT, "network": network, "seed_fingerprint": fp, "x": x,
               "need": need, "total": total, "holder": holders.get(x, ""), "y": y.hex()}
        p = out / ("tnwg.section-%d.json" % x)
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(sec, f, indent=1)
        files.append(str(p))
    pub = {"format": PUBLIC_FMT, "network": network, "coin_type": info["coin_type"],
           "seed_fingerprint": fp, "need": need, "total": total,
           "sections": {str(x): commitment(fp, x, y) for x, y in shares},
           "holders": {str(k): v for k, v in holders.items()},
           "account": 0, "ufvk": info["ufvk"], "uivk": info["uivk"], "addresses": info["addresses"], "transparent_index0": info.get("transparent_index0"),
           "created": int(time.time()), "tool": "chlohen-tnwg 0.4.1 (zcash_keys 0.17.0)"}
    if dice or coins:
        pub["randomness"] = {"mix": "chlohen-tnwg-mix-1", "dice": info.get("dice", "")}
    elif ceremony is not None:
        pub["randomness"] = {"source": "ceremony", "ceremony": CEREMONY, "commits": sorted(h.hex() for h in ceremony[0])}
    elif phrase is not None:
        pub["randomness"] = {"source": "existing-phrase"}
    with open(pub_path, "x") as f:
        json.dump(pub, f, indent=1)
    return str(pub_path), files, pub


def _load(path):
    with open(path) as f:
        return json.load(f)


def net_args(net):
    """Arguments for the key tool. A Mainnet file was accepted as unaudited when it was made."""
    return ["--network", net] + (["--accept-unaudited"] if net == "mainnet" else [])


def rebuild(pub_path, section_paths):
    pub = _load(pub_path)
    if pub.get("format") != PUBLIC_FMT or pub.get("network") not in NETS:
        raise TnwgError("bad-public", "not a TNWG public file")
    net = pub["network"]
    fp, pts = pub["seed_fingerprint"], {}
    for sp in section_paths:
        s = _load(sp)
        if s.get("format") != SECTION_FMT:
            raise TnwgError("bad-section", "%s is not a TNWG section" % sp)
        if s.get("network") != net:
            raise TnwgError("wrong-network", "%s is from the other network" % sp)
        if s.get("seed_fingerprint") != fp:
            raise TnwgError("wrong-seed", "%s belongs to a different seed" % sp)
        x, y = int(s["x"]), bytes.fromhex(s["y"])
        if pub["sections"].get(str(x)) != commitment(fp, x, y):
            raise TnwgError("damaged", "section %d does not match its check in the public file" % x)
        pts[x] = y
    if len(pts) < pub["need"]:
        raise TnwgError("not-enough", "need %d different sections, got %d" % (pub["need"], len(pts)))
    ent = combine(sorted(pts.items())[:pub["need"]])
    stdin = "entropy:" + ent.hex()
    del ent
    got = json.loads(_run(["derive"] + net_args(net), stdin))
    if got["seed_fingerprint"] != fp or got["ufvk"] != pub["ufvk"]:
        raise TnwgError("mismatch", "rebuilt seed does not give this public file's keys")
    return pub, stdin


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tnwg", description="ChloHen TNWG (Zcash Testnet by default; Mainnet with --network mainnet --accept-unaudited)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new"); n.add_argument("--out", required=True)
    n.add_argument("--sections", type=int, default=3); n.add_argument("--need", type=int, default=2)
    n.add_argument("--holder", action="append", default=[], metavar="X=NAME")
    n.add_argument("--dice", help='your own dice throws, mixed into the system randomness, e.g. "3 6 1 4"')
    n.add_argument("--sides", type=int, default=6, help="sides on each die (default 6)")
    n.add_argument("--coins", help='your own coin flips, mixed in like dice, e.g. "H T H" or bits "1 0 1"')
    for q in (n,):
        q.add_argument("--network", default="testnet", choices=sorted(NETS))
        q.add_argument("--accept-unaudited", action="store_true", help="needed for Mainnet: TNWG is not independently audited")
    n.add_argument("--phrase-stdin", action="store_true",
                   help="split an existing 24-word phrase read from stdin instead of making a new seed")
    cer = sub.add_parser("ceremony"); csub = cer.add_subparsers(dest="ccmd", required=True)
    cp = csub.add_parser("part"); cp.add_argument("--out", required=True); cp.add_argument("--name", default="")
    cp.add_argument("--dice"); cp.add_argument("--sides", type=int, default=6); cp.add_argument("--coins")
    cn = csub.add_parser("new"); cn.add_argument("--out", required=True); cn.add_argument("--codes", required=True)
    cn.add_argument("--sections", type=int, default=3); cn.add_argument("--need", type=int, default=2)
    cn.add_argument("--holder", action="append", default=[], metavar="X=NAME")
    cn.add_argument("--network", default="testnet", choices=sorted(NETS)); cn.add_argument("--accept-unaudited", action="store_true")
    for name in ("derive", "phrase"):
        d = sub.add_parser(name); d.add_argument("public"); d.add_argument("sections", nargs="+")
        if name == "derive":
            d.add_argument("--account", type=int, default=0); d.add_argument("--count", type=int, default=1)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "ceremony" and a.ccmd == "part":
            if bool(a.dice) == bool(a.coins):
                raise TnwgError("bad-arg", "give your throws with --dice or --coins")
            rec = dice_record(a.dice, a.sides) if a.dice else coin_record(a.coins)
            c, h = ceremony_part(os.urandom(32), rec)
            name = a.name.replace(":", " ").strip()[:40]
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write("TNWG-R1:%s:%s\n" % (c.hex(), name))
            print(json.dumps({"commit_code": "TNWG-C1:%s:%s" % (h.hex(), name), "reveal_file": a.out, "record": rec,
                              "next": "Send the commit code now. Send the reveal code (in the file) only when every commit code is in."}, indent=1))
            return 0
        if a.cmd == "ceremony" and a.ccmd == "new":
            holders = {}
            for h in a.holder:
                x, _, nm = h.partition("="); holders[int(x)] = nm
            pub_path, files, pub = new(a.out, a.sections, a.need, holders, ceremony=read_codes(open(a.codes).read()),
                                       network=a.network, accept_unaudited=a.accept_unaudited)
            print(json.dumps({"public": pub_path, "sections": files, "need": pub["need"], "seed_fingerprint": pub["seed_fingerprint"],
                              "people": len(pub["randomness"]["commits"])}, indent=1))
            return 0
        if a.cmd == "new":
            holders = {}
            for h in a.holder:
                x, _, nm = h.partition("="); holders[int(x)] = nm
            phrase = sys.stdin.read() if a.phrase_stdin else None
            pub_path, files, pub = new(a.out, a.sections, a.need, holders, a.dice, a.sides, a.coins, phrase,
                                       network=a.network, accept_unaudited=a.accept_unaudited)
            print(json.dumps({"public": pub_path, "sections": files, "need": pub["need"],
                              "seed_fingerprint": pub["seed_fingerprint"], "addresses": pub["addresses"],
                              "next": "Give each section to a different holder. Any %d rebuild the seed." % pub["need"]},
                             indent=1))
        elif a.cmd == "derive":
            pub, stdin = rebuild(a.public, a.sections)
            out = _run(["derive", "--account", str(a.account), "--count", str(a.count)] + net_args(pub["network"]), stdin)
            print(out, end="")
        else:
            pub, stdin = rebuild(a.public, a.sections)
            print(_run(["phrase"], stdin), end="")
            print("(%s. Anyone who sees these words controls this wallet.)" % ("MAINNET: real ZEC" if pub["network"] == "mainnet" else "Testnet"), file=sys.stderr)
    except TnwgError as e:
        print("error [%s]: %s" % (e.code, e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
