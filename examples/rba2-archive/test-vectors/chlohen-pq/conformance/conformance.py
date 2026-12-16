#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Conformance kit for ChloHen-PQ Sign v2 (see README.md in this folder).

  python3 conformance.py run [--out python.jsonl]          the Python reference's report
  python3 conformance.py check REPORT                       one report against the expected results
  python3 conformance.py compare REPORT REPORT ...          several reports side by side, with every difference

A report is JSON Lines, format chlohen-pq-sign-v2-conformance-1: a header line, then one line per case.
Any implementation in any language can write one; nothing here depends on how it was produced.
Standard library only (`run` also needs the reference implementation's own dependencies).
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent / "chlohen-pq-sign-v2.json"
FORMAT = "chlohen-pq-sign-v2-conformance-1"


def vectors_sha256(path=VECTORS):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_report(path):
    lines = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    if not lines or lines[0].get("format") != FORMAT:
        raise SystemExit("%s: not a %s report (the first line must be its header)" % (path, FORMAT))
    head, rows = lines[0], {}
    for r in lines[1:]:
        if r.get("case") in rows:
            raise SystemExit("%s: case %r appears twice" % (path, r.get("case")))
        rows[r.get("case")] = r.get("results")
    return head, rows


def show(results):
    if results is None:
        return "(missing)"
    return ", ".join(("ok " + "+".join(s[:6] for s in r.get("signed_by", []))) if r.get("ok") else r.get("code", "?") for r in results)


def cmd_run(a):
    sys.path.insert(0, str(HERE.parent))
    import make_sign_v2_vectors as M
    try:
        M.S._mldsa()
    except Exception as e:   # no report at all: a report without ML-DSA would look like 'bad-signature' everywhere
        sys.exit("cannot write a report on this computer: %s" % e)
    doc = json.loads(VECTORS.read_text())
    out = [json.dumps({"format": FORMAT, "implementation": "chlohen_sign.py (Python reference)", "version": "v2 revision 2",
                       "vectors_sha256": vectors_sha256(), "cases": len(doc["cases"])})]
    for c in doc["cases"]:
        out.append(json.dumps({"case": c["name"], "results": M.run_case(c)}))
    text = "\n".join(out) + "\n"
    if a.out:
        Path(a.out).write_text(text)
        print("wrote %s: %d cases" % (a.out, len(doc["cases"])))
    else:
        sys.stdout.write(text)


def cmd_compare(a):
    doc = json.loads(Path(a.vectors).read_text())
    want_sha = vectors_sha256(a.vectors)
    reports = [(p, *load_report(p)) for p in a.reports]
    names = [c["name"] for c in doc["cases"]]
    expected = {c["name"]: c["expected"] for c in doc["cases"]}
    bad = False
    for p, head, rows in reports:
        note = "" if head.get("vectors_sha256") == want_sha else "  WARNING: made from a different vectors file"
        extra = sorted(set(rows) - set(names))
        print("%s: %s%s%s" % (p, head.get("implementation", "?"), note, ("  (unknown cases: %s)" % ", ".join(extra)) if extra else ""))
        bad |= bool(note) or bool(extra)
    diffs = []
    for n in names:
        got = [rows.get(n) for _, _, rows in reports]
        if any(g != expected[n] for g in got):
            diffs.append((n, expected[n], got))
    if diffs:
        table = [["case", "expected"] + ["report %d" % (k + 1) for k in range(len(reports))]]
        for n, e, got in diffs:
            table.append([n, show(e)] + [("same" if g == e else show(g)) for g in got])
        widths = [max(len(row[k]) for row in table) for k in range(len(table[0]))]
        print()
        for row in table:
            print("  ".join(cell.ljust(widths[k]) for k, cell in enumerate(row)).rstrip())
    print()
    for k, (_p, _, rows) in enumerate(reports, 1):
        agree = sum(rows.get(n) == expected[n] for n in names)
        print("report %d: %d of %d cases give the expected result" % (k, agree, len(names)))
    if len(reports) > 1:
        split = sum(len({json.dumps(rows.get(n), sort_keys=True) for _, _, rows in reports}) > 1 for n in names)
        print("reports disagree with each other on %d case(s)" % split)
    sys.exit(1 if (diffs or bad) else 0)


def main():
    ap = argparse.ArgumentParser(description="ChloHen-PQ Sign v2 conformance kit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="write the Python reference's report")
    r.add_argument("--out")
    for name in ("check", "compare"):
        c = sub.add_parser(name)
        c.add_argument("reports", nargs="+" if name == "compare" else 1)
        c.add_argument("--vectors", default=str(VECTORS))
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    else:
        cmd_compare(a)


if __name__ == "__main__":
    main()
