#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared signature budget (budget_pool.py). AiA (AI-assisted)."""
import os
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import budget_pool as BP  # noqa: E402

ok = []


def check(name, cond):
    ok.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name)


def refuses(f, *a):
    try:
        f(*a)
        return False
    except BP.PoolError:
        return True


d = tempfile.mkdtemp()
pool = BP.Pool.create(os.path.join(d, "pool.json"), "key-1", "regular")
check("a regular key's pool holds 2^21 signatures", pool.status()["budget"] == 2 ** 21)
a = pool.allocate("hsm-a", 550_000)
b = pool.allocate("hsm-b", 550_000)
check("two machines get sectors that do not overlap", a["end"] <= b["start"])
sa = BP.Sector(os.path.join(d, "a.json"), a)
check("a machine signs inside its sector", sa.take(10) == 10 and sa.left() == 549_990)
check("a machine refuses to sign past its sector", refuses(sa.take, 549_991))
pool.report("hsm-a", 10)
check("reports only go up", refuses(pool.report, "hsm-a", 5))
check("a report can't exceed the sector", refuses(pool.report, "hsm-a", 550_001))
st = pool.status()
check("status: 1,100,000 handed out, 10 used, 997,152 left", (st["handed_out"], st["used_reported"], st["left"])
      == (1_100_000, 10, 2 ** 21 - 1_100_000))
check("alarm at 50%, not yet at 75%", st["alarms"] == ["50% of the budget is handed out"] and not st["rotate"])
pool.allocate("hsm-c", 650_000)
st = pool.status()
check("past 80%: alarms at 50/75% and advice to move to a fresh key", len(st["alarms"]) == 2 and st["rotate"])
check("the pool refuses to hand out more than the budget", refuses(pool.allocate, "hsm-d", 400_000))
check("a sector is never handed out twice, so a lost machine costs only its unused sector",
      len({(s["start"], s["end"]) for s in pool.read()["sectors"]}) == 3)

pool2 = BP.Pool.create(os.path.join(d, "pool2.json"), "key-2", "high-volume")
got = []
threads = [threading.Thread(target=lambda m=m: got.append(pool2.allocate("m%d" % m, 1000))) for m in range(20)]
[t.start() for t in threads]
[t.join() for t in threads]
ranges = sorted((g["start"], g["end"]) for g in got)
check("20 coordinators allocating at once get 20 disjoint sectors (file lock)",
      len(ranges) == 20 and all(ranges[i][1] <= ranges[i + 1][0] for i in range(19)) and ranges[-1][1] == 20_000)
check("a high-volume key's pool holds 2^28", pool2.status()["budget"] == 2 ** 28)
print("%d of %d checks pass" % (sum(ok), len(ok)))
sys.exit(0 if all(ok) else 1)
