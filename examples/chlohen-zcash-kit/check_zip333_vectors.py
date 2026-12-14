#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check our ZIP 32 registered derivation, ZIP 333 path and Bonsai key generation against the official ZIP 333 vectors
(zcash-test-vectors zip_0333, as rendered into Rust). Reads the vectors as data only.
  python3 check_zip333_vectors.py path/to/zip_0333.rs"""
import re
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import zip48_keys as Z  # noqa: E402


def blocks(text):
    for m in re.finditer(r"TestVector \{(.*?)\n    \},", text, re.S):
        body, v = m.group(1), {}
        for name, val in re.findall(r"(\w+): (&?\[.*?\]|\"\w+\"|\d+),", body, re.S):
            if val.startswith('"'):
                v[name] = val.strip('"')
            elif val[0] in "&[":
                v[name] = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", val))
            else:
                v[name] = int(val)
        yield v


ok = total = 0
for v in (b for b in blocks(open(sys.argv[1]).read()) if "seed" in b):
    total += 1
    coin = {"mainnet": 133, "testnet": 1, "regtest": 1}[v["network"]]
    node = Z.reg_kd(Z.CONTEXT_STRING, v["seed"], 333)
    for i in (coin, v["account"], v["scope"]):
        node = Z.ckd_reg(node, i + Z.HARDENED)
    c = Z.derive_child_cryptovalue(node, v["index"] + Z.HARDENED, bytes([v["scheme"], v["mode"]]))
    good = c[:40] == v["k"] and c[40:60] == v["s"]
    if good:
        key = Z.BS.Key(c[:40], c[40:60], Z.BS.CUSTODY if v["mode"] else Z.BS.REGULAR)
        good = key.public == v["public_key"] and v["body"] == b"\x28" + key.public + b"\xba"
    ok += good
    print("PASS" if good else "FAIL", v["network"], "account", v["account"], "index", v["index"], "mode", v["mode"])
print("%d of %d ZIP 333 vectors" % (ok, total))
sys.exit(0 if ok == total else 1)
