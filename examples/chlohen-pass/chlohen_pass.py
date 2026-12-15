# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors.
"""ChloHen Pass v0.1: quantum-safe passports for AI agents, and a two-person rule for their risky actions.

* PASSPORT: an agent's own ML-DSA-65 public key, its name, operator, purpose and the actions it may take, signed by
  K of N named sponsors (a ChloHen-PQ Sign policy + bundle). Anyone can check who stands behind an agent.
* PROOF: a site sends a one-time challenge; the agent signs it with its own key, bound to the site and the passport.
* GATE: an action listed as risky needs a REQUEST signed by the agent, then K sponsor APPROVALS of that exact request.
  One signed DENIAL stops it. A RECEIPT works once (the executor keeps a ledger of spent receipts) and expires.
* REVOCATION: K sponsors sign a revocation of a passport id; checks given the revocation list refuse it.
Everything is built on chlohen_sign.py (ChloHen-PQ Sign v1). Specification: CHLOHEN-PASS.md.
"""
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

try:
    from rosebyte_rba2 import chlohen_sign as CS
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rba2-archive"))
    import chlohen_sign as CS

PASS_FMT, PROOF_FMT = "chlohen-pass-1", "chlohen-pass-proof-1"
REQ_FMT, RECEIPT_FMT, REVOKE_FMT = "chlohen-gate-request-1", "chlohen-gate-receipt-1", "chlohen-pass-revocation-1"
MAX_TTL = 7 * 86400


class PassError(ValueError):
    pass


canon = CS.canon
digest = lambda obj: hashlib.sha256(canon(obj)).hexdigest()


def _clean(s, n, what):
    if not isinstance(s, str) or not 1 <= len(s) <= n or any(ord(c) < 32 for c in s):
        raise PassError("%s: 1 to %d printable characters" % (what, n))
    return s


def _actions(xs, what):
    if not isinstance(xs, list) or len(xs) > 64:
        raise PassError(what + ": a list of up to 64 action names")
    for a in xs:
        _clean(a, 40, "action name")
        if not all(c.isalnum() or c in "._-" for c in a):
            raise PassError("action names use letters, digits, . _ - only: %r" % a)
    return sorted(set(xs))


def _fp_of_seed(seed):
    return CS.fingerprint(CS.keypair(seed)[1])


# ---------------------------------------------------------------- passports
def passport_body(agent_pub, name, operator, purpose, sponsors, need, actions, risky, days=90, now=None):
    """The unsigned passport. agent_pub: the agent's signing-key public file (chlohen_sign). sponsors: their public
    files. actions: what the agent may do at all; risky: the subset that needs the gate."""
    pk = CS.check_public(agent_pub)
    actions, risky = _actions(actions, "actions"), _actions(risky, "risky")
    if not set(risky) <= set(actions):
        raise PassError("every risky action must also be listed in actions")
    if not 1 <= days <= 366:
        raise PassError("a passport lasts 1 to 366 days")
    policy = CS.new_policy("sponsors of " + name, need, sponsors)
    if any(s["key"] == agent_pub["key"] for s in policy["signers"]):
        raise PassError("an agent cannot sponsor itself")
    t = int(now if now is not None else time.time())
    body = {"format": PASS_FMT, "agent": {"name": _clean(name, 80, "name"), "operator": _clean(operator, 120, "operator"),
            "purpose": _clean(purpose, 300, "purpose"), "key": agent_pub["key"], "suite": agent_pub["suite"], "public": pk.hex()},
            "sponsors": policy, "actions": actions, "risky": risky, "issued": t, "expires": t + days * 86400}
    body["id"] = digest(body)[:32]
    return body


def _pass_statement(body, when=None):
    return CS.statement(sha256=digest(body), label="ChloHen Pass for " + body["agent"]["name"], purpose="pass-sponsor", when=when)


def sponsor_sign(body, sponsor_seed, first=None):
    """A sponsor signs the passport. Later sponsors pass the first signature so all sign the same statement."""
    _check_body(body)
    st = first["statement"] if first else _pass_statement(body)
    if st["sha256"] != digest(body) or st["purpose"] != "pass-sponsor":
        raise PassError("that first signature is for a different passport")
    if _fp_of_seed(sponsor_seed) not in {s["key"] for s in body["sponsors"]["signers"]}:
        raise PassError("this key is not one of the passport's sponsors")
    return CS.sign(sponsor_seed, st)


def _check_body(body):
    if not isinstance(body, dict) or body.get("format") != PASS_FMT:
        raise PassError("not a ChloHen Pass")
    if digest({k: v for k, v in body.items() if k not in ("id", "signatures")})[:32] != body.get("id"):
        raise PassError("the passport was altered (its id does not match)")
    CS.check_policy(body["sponsors"])
    a = body["agent"]
    if CS.fingerprint(bytes.fromhex(a["public"]), a["suite"]) != a["key"]:
        raise PassError("the agent key does not match its fingerprint")
    return body


def assemble(body, sigs):
    return dict(_core(body), signatures=CS.bundle(body["sponsors"], sigs))


def _core(pp):
    return {k: v for k, v in pp.items() if k != "signatures"}


def verify_passport(pp, now=None, revocations=()):
    """Valid when K different sponsors signed this exact passport, it has not expired, and no valid revocation
    names it. Returns a short summary; raises PassError."""
    body = _check_body(_core(pp))
    try:
        r = CS.verify_bundle(pp.get("signatures") or {}, body["sponsors"])
    except CS.SignError as e:
        raise PassError("sponsors: " + str(e))
    if r["statement"]["sha256"] != digest(body) or r["statement"]["purpose"] != "pass-sponsor":
        raise PassError("the sponsor signatures are for a different passport")
    t = int(now if now is not None else time.time())
    if t > body["expires"]:
        raise PassError("this passport expired")
    for rv in revocations:
        if rv.get("passport") == body["id"]:
            try:
                check_revocation(rv, pp)
            except PassError:
                continue                                   # a forged revocation is ignored, not trusted
            raise PassError("this passport was revoked by its sponsors: " + rv.get("reason", ""))
    return {"id": body["id"], "agent": body["agent"]["name"], "operator": body["agent"]["operator"],
            "sponsored_by": [s.get("holder") or s["key"] for s in body["sponsors"]["signers"] if s["key"] in r["signed_by"]],
            "need": body["sponsors"]["need"], "risky": body["risky"], "expires": body["expires"]}


# ---------------------------------------------------------------- proof of holding the passport
def challenge(site):
    return {"site": _clean(site, 200, "site"), "nonce": secrets.token_hex(16), "time": int(time.time())}


def prove(pp, agent_seed, ch):
    body = _check_body(_core(pp))
    if _fp_of_seed(agent_seed) != body["agent"]["key"]:
        raise PassError("this is not the agent key named in the passport")
    st = CS.statement(sha256=digest({"challenge": ch, "passport": body["id"]}), label="proof for " + ch["site"][:200], purpose="pass-proof")
    return {"format": PROOF_FMT, "passport": body["id"], "challenge": ch, "sig": CS.sign(agent_seed, st)}


def verify_proof(pp, proof, ch, max_age=300, now=None):
    """The site gives the challenge IT issued (not the one in the proof) and remembers used nonces itself."""
    body = _check_body(_core(pp))
    if proof.get("format") != PROOF_FMT or proof.get("passport") != body["id"] or proof.get("challenge") != ch:
        raise PassError("the proof is for another challenge or passport")
    t = int(now if now is not None else time.time())
    if t - ch["time"] > max_age:
        raise PassError("the challenge is too old")
    try:
        st = CS.verify(proof["sig"], trusted=body["agent"]["key"])
    except CS.SignError as e:
        raise PassError("proof: " + str(e))
    if st["sha256"] != digest({"challenge": ch, "passport": body["id"]}) or st["purpose"] != "pass-proof":
        raise PassError("the proof signs something else")
    return True


# ---------------------------------------------------------------- the gate: K sponsors approve a risky action
def request(pp, agent_seed, action, details, reason, ttl=3600, now=None):
    body = _check_body(_core(pp))
    if action not in body["actions"]:
        raise PassError("the passport does not allow action %r at all" % action)
    if not 60 <= ttl <= MAX_TTL:
        raise PassError("ttl: 60 seconds to 7 days")
    if _fp_of_seed(agent_seed) != body["agent"]["key"]:
        raise PassError("only the passport's agent can make requests")
    t = int(now if now is not None else time.time())
    req = {"format": REQ_FMT, "passport": body["id"], "action": action, "details": details, "reason": _clean(reason, 500, "reason"),
           "created": t, "expires": t + int(ttl), "nonce": secrets.token_hex(12)}
    canon(details)                                         # must be plain JSON
    req["id"] = digest(req)[:32]
    req["agent_sig"] = CS.sign(agent_seed, CS.statement(sha256=digest(_req_core(req)), label="request " + action, purpose="gate-request"))
    return req


def _req_core(req):
    return {k: v for k, v in req.items() if k != "agent_sig"}


def _check_request(pp, req):
    body = _check_body(_core(pp))
    if req.get("format") != REQ_FMT or req.get("passport") != body["id"]:
        raise PassError("this request is for another passport")
    if digest({k: v for k, v in req.items() if k not in ("id", "agent_sig")})[:32] != req.get("id"):
        raise PassError("the request was altered")
    try:
        st = CS.verify(req["agent_sig"], trusted=body["agent"]["key"])
    except (CS.SignError, KeyError) as e:
        raise PassError("request not signed by the passport's agent: %s" % e)
    if st["sha256"] != digest(_req_core(req)) or st["purpose"] != "gate-request":
        raise PassError("the agent's signature is for something else")
    return body


def summary(req):
    """What a sponsor is shown before approving: everything that will be signed, in plain words."""
    d = json.dumps(req["details"], indent=2, sort_keys=True)
    return ("Agent wants to: %s\nReason: %s\nDetails:\n%s\nRequest %s, valid until %s UTC" %
            (req["action"], req["reason"], d, req["id"], time.strftime("%d %b %Y %H:%M", time.gmtime(req["expires"]))))


def decide(pp, req, sponsor_seed, approve=True, now=None):
    """A sponsor approves or denies this exact request (its full digest is signed)."""
    body = _check_request(pp, req)
    if _fp_of_seed(sponsor_seed) not in {s["key"] for s in body["sponsors"]["signers"]}:
        raise PassError("this key is not one of the passport's sponsors")
    if int(now if now is not None else time.time()) > req["expires"]:
        raise PassError("this request has expired")
    return CS.sign(sponsor_seed, CS.statement(sha256=digest(req), label=("approve " if approve else "deny ") + req["action"],
                                              purpose="gate-approve" if approve else "gate-deny"))


def status(pp, req, decisions, now=None):
    """Counts valid decisions. Returns ('approved', receipt) | ('denied', who) | ('expired', None) | ('waiting', n)."""
    body = _check_request(pp, req)
    allowed = {s["key"]: s for s in body["sponsors"]["signers"]}
    yes, no = {}, []
    for d in decisions:
        try:
            st = CS.verify(d, trusted=set(allowed))
        except CS.SignError:
            continue                                       # forged or damaged decisions never count
        if st["sha256"] != digest(req):
            continue
        if st["purpose"] == "gate-deny":
            no.append(allowed[d["signer"]].get("holder") or d["signer"])
        elif st["purpose"] == "gate-approve":
            yes.setdefault(d["signer"], d)
    if no:
        return "denied", no
    if int(now if now is not None else time.time()) > req["expires"]:
        return "expired", None
    if len(yes) >= body["sponsors"]["need"]:
        return "approved", {"format": RECEIPT_FMT, "request": req, "approvals": list(yes.values())[:max(body["sponsors"]["need"], 1)]}
    return "waiting", len(yes)


def check_receipt(pp, receipt, action, details, ledger_path, now=None, revocations=(), all_decisions=()):
    """For the code that actually performs the action. Checks the passport, that K sponsors approved THIS request,
    that it is the same action and details, that it has not expired, and that it was never used. Then spends it.
    all_decisions: every decision the executor can see for this request (for example the shared folder). A sponsor's
    NO given after the receipt was issued is found there and stops the action."""
    verify_passport(pp, now=now, revocations=revocations)
    if receipt.get("format") != RECEIPT_FMT:
        raise PassError("not a gate receipt")
    req = receipt["request"]
    body = _check_request(pp, req)
    if req["action"] != action or canon(req["details"]) != canon(details):
        raise PassError("the receipt approves a DIFFERENT action or different details")
    if int(now if now is not None else time.time()) > req["expires"]:
        raise PassError("the approval has expired")
    state, info = status(pp, req, list(receipt.get("approvals") or []) + list(all_decisions), now=now)
    if state != "approved":
        raise PassError("not approved: %s %s" % (state, info))
    led = Path(ledger_path)
    used = set(led.read_text().split()) if led.exists() else set()
    if req["id"] in used:
        raise PassError("this receipt was already used")
    with open(led, "a") as f:
        f.write(req["id"] + "\n")
    return {"action": action, "request": req["id"], "approved_by": [a["signer"] for a in receipt["approvals"]]}


def gate_required(pp, action):
    return action in _check_body(_core(pp))["risky"]


# ---------------------------------------------------------------- revocation
def revoke_sign(pp, sponsor_seed, reason, first=None):
    body = _check_body(_core(pp))
    if _fp_of_seed(sponsor_seed) not in {s["key"] for s in body["sponsors"]["signers"]}:
        raise PassError("only the passport's sponsors can revoke it")
    st = first["statement"] if first else CS.statement(sha256=digest({"revoke": body["id"], "reason": reason}), label="revoke " + body["id"], purpose="pass-revoke")
    return CS.sign(sponsor_seed, st)


def revocation(pp, sigs, reason):
    body = _check_body(_core(pp))
    return {"format": REVOKE_FMT, "passport": body["id"], "reason": _clean(reason, 300, "reason"), "signatures": CS.bundle(body["sponsors"], sigs)}


def check_revocation(rv, pp):
    body = _check_body(_core(pp))
    if rv.get("format") != REVOKE_FMT or rv.get("passport") != body["id"]:
        raise PassError("not a revocation of this passport")
    try:
        r = CS.verify_bundle(rv["signatures"], body["sponsors"])
    except CS.SignError as e:
        raise PassError("revocation: " + str(e))
    if r["statement"]["sha256"] != digest({"revoke": body["id"], "reason": rv["reason"]}) or r["statement"]["purpose"] != "pass-revoke":
        raise PassError("the revocation signatures are for something else")
    return True
