#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen Pass command line: passports for AI agents, and the two-person rule for their risky actions.

  key-new NAME --out DIR                                  a signing key (NAME.public.json + NAME.section.json, keep it secret)
  issue --agent A.public.json --name N --operator O --purpose P --sponsors S1,S2,S3 --need 2 --actions a,b --risky b
  sponsor DRAFT --key K.public.json --section K.section.json [--first FIRST.sig.json] --out SIG
  assemble DRAFT SIG [SIG ...] --out PASSPORT                verify PASSPORT [--revocation R ...]
  challenge SITE --out CH        prove PASSPORT CH --key --section --out PROOF        check-proof PASSPORT CH PROOF
  request PASSPORT --gate DIR --key --section --action A --details JSON --reason R [--ttl SECONDS]
  approve|deny PASSPORT --gate DIR --id ID --key --section [--yes]
  status PASSPORT --gate DIR --id ID                       execute PASSPORT --gate DIR --id ID --action A --details JSON
  revoke PASSPORT --key --section --reason R [--first SIG] --out SIG     revocation PASSPORT SIG [SIG ...] --reason R --out R
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chlohen_pass as P

CS = P.CS
load = lambda p: json.loads(Path(p).read_text())


def save(p, obj, secret=False):
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    Path(p).write_text(json.dumps(obj, indent=1, sort_keys=True))
    if secret:
        os.chmod(p, 0o600)
    return p


def seed(a):
    return CS.rebuild_seed(load(a.key), [load(a.section)])


def decisions(gate, rid):
    d = Path(gate) / "decisions" / rid
    return [load(f) for f in sorted(d.glob("*.json"))] if d.is_dir() else []


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key-new"); k.add_argument("name"); k.add_argument("--out", required=True)
    i = sub.add_parser("issue")
    for f in ("agent", "name", "operator", "purpose", "sponsors", "actions", "out"):
        i.add_argument("--" + f, required=True)
    i.add_argument("--need", type=int, required=True); i.add_argument("--risky", default=""); i.add_argument("--days", type=int, default=90)
    s = sub.add_parser("sponsor"); s.add_argument("draft")
    for c in (s,):
        c.add_argument("--key", required=True); c.add_argument("--section", required=True); c.add_argument("--first"); c.add_argument("--out", required=True)
    a = sub.add_parser("assemble"); a.add_argument("draft"); a.add_argument("sigs", nargs="+"); a.add_argument("--out", required=True)
    v = sub.add_parser("verify"); v.add_argument("passport"); v.add_argument("--revocation", action="append", default=[])
    c = sub.add_parser("challenge"); c.add_argument("site"); c.add_argument("--out", required=True)
    p = sub.add_parser("prove"); p.add_argument("passport"); p.add_argument("challenge")
    p.add_argument("--key", required=True); p.add_argument("--section", required=True); p.add_argument("--out", required=True)
    cp = sub.add_parser("check-proof"); cp.add_argument("passport"); cp.add_argument("challenge"); cp.add_argument("proof")
    r = sub.add_parser("request"); r.add_argument("passport"); r.add_argument("--gate", required=True)
    for f in ("key", "section", "action", "details", "reason"):
        r.add_argument("--" + f, required=True)
    r.add_argument("--ttl", type=int, default=3600)
    for name in ("approve", "deny"):
        d = sub.add_parser(name); d.add_argument("passport"); d.add_argument("--gate", required=True); d.add_argument("--id", required=True)
        d.add_argument("--key", required=True); d.add_argument("--section", required=True); d.add_argument("--yes", action="store_true")
    st = sub.add_parser("status"); st.add_argument("passport"); st.add_argument("--gate", required=True); st.add_argument("--id", required=True)
    ex = sub.add_parser("execute"); ex.add_argument("passport"); ex.add_argument("--gate", required=True); ex.add_argument("--id", required=True)
    ex.add_argument("--action", required=True); ex.add_argument("--details", required=True); ex.add_argument("--revocation", action="append", default=[])
    rv = sub.add_parser("revoke"); rv.add_argument("passport"); rv.add_argument("--key", required=True); rv.add_argument("--section", required=True)
    rv.add_argument("--reason", required=True); rv.add_argument("--first"); rv.add_argument("--out", required=True)
    rl = sub.add_parser("revocation"); rl.add_argument("passport"); rl.add_argument("sigs", nargs="+"); rl.add_argument("--reason", required=True); rl.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "key-new":
        pub, secs = CS.new_sign_key(total=1, need=1, holders={1: a.name})
        pub["holder"] = a.name
        print(save(Path(a.out) / (a.name + ".public.json"), pub), save(Path(a.out) / (a.name + ".section.json"), secs[0], secret=True))
        print("fingerprint", pub["key"], "- keep the section file secret; it IS the key")
    elif a.cmd == "issue":
        body = P.passport_body(load(a.agent), a.name, a.operator, a.purpose, [load(x) for x in a.sponsors.split(",")], a.need,
                               [x for x in a.actions.split(",") if x], [x for x in a.risky.split(",") if x], days=a.days)
        save(a.out, body); print("draft", body["id"], "- each sponsor now runs: sponsor", a.out)
    elif a.cmd == "sponsor":
        body = load(a.draft)
        print("You are vouching for this agent:\n" + json.dumps({k: body[k] for k in ("agent", "actions", "risky")}, indent=1))
        save(a.out, P.sponsor_sign(body, seed(a), first=load(a.first) if a.first else None)); print("signed:", a.out)
    elif a.cmd == "assemble":
        pp = P.assemble(load(a.draft), [load(x) for x in a.sigs]); P.verify_passport(pp); save(a.out, pp); print("passport", pp["id"], "->", a.out)
    elif a.cmd == "verify":
        print(json.dumps(P.verify_passport(load(a.passport), revocations=[load(x) for x in a.revocation]), indent=1))
    elif a.cmd == "challenge":
        save(a.out, P.challenge(a.site)); print("challenge ->", a.out)
    elif a.cmd == "prove":
        save(a.out, P.prove(load(a.passport), seed(a), load(a.challenge))); print("proof ->", a.out)
    elif a.cmd == "check-proof":
        P.verify_proof(load(a.passport), load(a.proof), load(a.challenge)); print("VALID: the agent holds this passport")
    elif a.cmd == "request":
        pp = load(a.passport)
        req = P.request(pp, seed(a), a.action, json.loads(a.details), a.reason, ttl=a.ttl)
        save(Path(a.gate) / "requests" / (req["id"] + ".json"), req)
        need = "needs approval by %d sponsors" % pp["sponsors"]["need"] if P.gate_required(pp, a.action) else "not a risky action"
        print("request", req["id"], "-", need)
    elif a.cmd in ("approve", "deny"):
        pp, req = load(a.passport), load(Path(a.gate) / "requests" / (a.id + ".json"))
        print(P.summary(req))
        if not a.yes and input("\n%s this exact request? [y/N] " % a.cmd.title()).strip().lower() != "y":
            print("nothing signed"); return 1
        d = P.decide(pp, req, seed(a), approve=a.cmd == "approve")
        print(a.cmd + "d:", save(Path(a.gate) / "decisions" / a.id / (d["signer"] + ".json"), d))
    elif a.cmd == "status":
        pp, req = load(a.passport), load(Path(a.gate) / "requests" / (a.id + ".json"))
        state, info = P.status(pp, req, decisions(a.gate, a.id))
        if state == "approved":
            save(Path(a.gate) / "receipts" / (a.id + ".json"), info); info = "receipt in receipts/%s.json" % a.id
        print(state, info)
    elif a.cmd == "execute":
        pp, rid = load(a.passport), a.id
        rc = load(Path(a.gate) / "receipts" / (rid + ".json"))
        r = P.check_receipt(pp, rc, a.action, json.loads(a.details), Path(a.gate) / "spent.txt",
                            revocations=[load(x) for x in a.revocation], all_decisions=decisions(a.gate, rid))
        print("GO:", json.dumps(r))
    elif a.cmd == "revoke":
        save(a.out, P.revoke_sign(load(a.passport), seed(a), a.reason, first=load(a.first) if a.first else None)); print("signed:", a.out)
    elif a.cmd == "revocation":
        rv = P.revocation(load(a.passport), [load(x) for x in a.sigs], a.reason); P.check_revocation(rv, load(a.passport))
        save(a.out, rv); print("revocation ->", a.out, "- publish it where verifiers look")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (P.PassError, CS.SignError) as e:
        print("refused:", e, file=sys.stderr); sys.exit(2)
