#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A signature budget shared by several signing machines that use one Bonsai key (for exchanges and custodians).

A Bonsai key may make at most 2^21 signatures (regular) or 2^28 (high-volume), ZIP 274. When one key lives on several
machines, their signatures must add up to no more than that, even while they can't reach each other. This follows the
"sectorization" and "pre-assigning states" approaches of RFC 10033 (Hash-Based Signatures: State and Backup
Management): the pool hands each machine a sector, a range of the budget that no other machine ever gets. A machine
signs only inside its sector, counts locally, and reports back when it can. A sector is never handed out twice, so a
lost machine costs at most its unused sector, never a double count.

  pool = Pool.create(path, key_id, mode)        a new pool file for one key
  pool.allocate(machine, size)                  a new sector for a machine
  Sector(...).take(n)                           on the machine: reserve n signatures inside its sector
  pool.report(machine, used)                    record what a machine has used
  pool.status()                                 used, handed out, left, alarms, and when to move to a fresh key

Testnet only. Not audited. AiA (AI-assisted). Jack n Rose.
"""
import fcntl
import json
import os
import time

BUDGET = {"regular": 2 ** 21, "high-volume": 2 ** 28}
ALARMS = (0.5, 0.75, 0.9)            # share of the budget handed out at which the pool warns
ROTATE_AT = 0.8                      # advise a fresh key once this share is handed out


class PoolError(Exception):
    pass


class Pool:
    def __init__(self, path):
        self.path = path

    @classmethod
    def create(cls, path, key_id, mode):
        if mode not in BUDGET:
            raise PoolError("mode is regular or high-volume")
        if os.path.exists(path):
            raise PoolError("a pool already exists at %s" % path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"format": "chlohen-budget-pool-1", "key": key_id, "mode": mode, "budget": BUDGET[mode],
                       "next": 0, "sectors": [], "events": []}, f)
        return cls(path)

    def _update(self, change):
        """Read, change and write the pool under an exclusive lock, so two coordinators can't hand out one range."""
        # The lock is a separate file: the pool file itself is replaced on every write, and a lock held on a
        # replaced file would no longer exclude anyone.
        with open(self.path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            with open(self.path) as f:
                pool = json.load(f)
            out = change(pool)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as t:
                json.dump(pool, t)
                t.flush()
                os.fsync(t.fileno())
            os.replace(tmp, self.path)
            return out

    def read(self):
        with open(self.path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_SH)
            with open(self.path) as f:
                return json.load(f)

    def allocate(self, machine, size):
        def change(pool):
            if size <= 0:
                raise PoolError("a sector holds at least one signature")
            if pool["next"] + size > pool["budget"]:
                raise PoolError("only %d signatures are left in this key's budget: move to a fresh key"
                                % (pool["budget"] - pool["next"]))
            sector = {"machine": machine, "start": pool["next"], "end": pool["next"] + size, "used": 0,
                      "time": int(time.time())}
            pool["sectors"].append(sector)
            pool["next"] += size
            pool["events"].append(["allocate", machine, sector["start"], sector["end"], sector["time"]])
            return dict(sector)
        return self._update(change)

    def report(self, machine, used):
        """A machine reports how many signatures of its newest sector it has used. Reports only go up."""
        def change(pool):
            mine = [s for s in pool["sectors"] if s["machine"] == machine]
            if not mine:
                raise PoolError("no sector for %s" % machine)
            s = mine[-1]
            if not s["used"] <= used <= s["end"] - s["start"]:
                raise PoolError("a report must not go down or past the sector (%d to %d)" % (s["used"], s["end"] - s["start"]))
            s["used"] = used
            pool["events"].append(["report", machine, used, int(time.time())])
        self._update(change)

    def status(self):
        pool = self.read()
        handed, used, budget = pool["next"], sum(s["used"] for s in pool["sectors"]), pool["budget"]
        share = handed / budget
        alarms = ["%d%% of the budget is handed out" % int(a * 100) for a in ALARMS if share >= a]
        return {"key": pool["key"], "budget": budget, "handed_out": handed, "used_reported": used,
                "left": budget - handed, "alarms": alarms, "rotate": share >= ROTATE_AT,
                "machines": sorted({s["machine"] for s in pool["sectors"]})}


class Sector:
    """Kept on one machine: the signatures it may still make. Saved after every reservation, before signing."""

    def __init__(self, path, sector=None):
        self.path = path
        if sector is not None:
            if os.path.exists(path):
                raise PoolError("this machine already holds a sector file")
            self._save(dict(sector, next=sector["start"]))

    def _save(self, s):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def take(self, n=1):
        """Reserve n signatures; returns the number used so far in this sector. Refuses past the sector's end."""
        with open(self.path) as f:
            s = json.load(f)
        if s["next"] + n > s["end"]:
            raise PoolError("this machine's sector is used up: ask the pool for a new one")
        s["next"] += n
        self._save(s)
        return s["next"] - s["start"]

    def left(self):
        with open(self.path) as f:
            s = json.load(f)
        return s["end"] - s["next"]
