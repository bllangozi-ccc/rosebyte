#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChloHen Pass MCP server (stdio), for the AGENT. It can show its passport, prove it holds it, ask for approval of a
risky action and check the answer. It has no tool to approve anything: approvals come only from the sponsors.

Environment: PASS_FILE (passport.json), PASS_KEY and PASS_SECTION (the agent's own signing key), PASS_GATE (a folder
shared with the sponsors and with the code that performs actions).
"""
import json
import os
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chlohen_pass as P

VERSION, PROTOCOL = "0.1.0", "2025-06-18"
TOOLS = [
    {"name": "pass_show", "description": "Show this agent's passport: who it is, who vouches for it, which actions need human approval.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "pass_prove", "description": "Answer a site's one-time challenge to prove you hold this passport. Give the challenge exactly as the site sent it.",
     "inputSchema": {"type": "object", "properties": {"challenge": {"type": "object"}}, "required": ["challenge"]}},
    {"name": "gate_request", "description": "Ask your sponsors to approve a risky action (for example a payment). Nothing happens until enough of them approve; one of them can refuse.",
     "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}, "details": {"type": "object"},
                     "reason": {"type": "string"}, "ttl_minutes": {"type": "integer", "minimum": 1, "maximum": 10080}},
                     "required": ["action", "details", "reason"]}},
    {"name": "gate_status", "description": "Check a request: waiting, approved (a receipt is ready for the code that performs it), denied or expired.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
]


def env(n):
    v = os.environ.get(n)
    if not v:
        raise P.PassError("set %s for this server" % n)
    return v


def load(p):
    return json.loads(Path(p).read_text())


def seed():
    return P.CS.rebuild_seed(load(env("PASS_KEY")), [load(env("PASS_SECTION"))])


def call(name, args):
    pp = load(env("PASS_FILE"))
    if name == "pass_show":
        return P.verify_passport(pp)
    if name == "pass_prove":
        return P.prove(pp, seed(), args["challenge"])
    gate = Path(env("PASS_GATE"))
    if name == "gate_request":
        if not P.gate_required(pp, args["action"]):
            return {"note": "this action is allowed and is not risky: no approval needed"}
        req = P.request(pp, seed(), args["action"], args["details"], args["reason"], ttl=int(args.get("ttl_minutes", 60)) * 60)
        (gate / "requests").mkdir(parents=True, exist_ok=True)
        (gate / "requests" / (req["id"] + ".json")).write_text(json.dumps(req, indent=1, sort_keys=True))
        return {"id": req["id"], "needs": pp["sponsors"]["need"], "expires": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(req["expires"])),
                "next": "wait for your sponsors; check with gate_status"}
    if name == "gate_status":
        rid = "".join(c for c in str(args["id"]) if c in "0123456789abcdef")[:32]
        req = load(gate / "requests" / (rid + ".json"))
        d = gate / "decisions" / rid
        state, info = P.status(pp, req, [load(f) for f in sorted(d.glob("*.json"))] if d.is_dir() else [])
        if state == "approved":
            (gate / "receipts").mkdir(parents=True, exist_ok=True)
            (gate / "receipts" / (rid + ".json")).write_text(json.dumps(info, indent=1, sort_keys=True))
            return {"state": state, "receipt": "receipts/%s.json" % rid}
        return {"state": state, "detail": info}
    raise P.PassError("unknown tool: %s" % name)


def handle(msg):
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion") or PROTOCOL, "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "chlohen-pass", "title": "ChloHen Pass", "version": VERSION},
                "instructions": "Your passport says who vouches for you. Risky actions need your sponsors' approval: request it, "
                                "then check its status. You cannot approve your own requests."}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        try:
            return {"content": [{"type": "text", "text": json.dumps(call(params.get("name"), params.get("arguments") or {}), indent=1)}], "isError": False}
        except (P.PassError, P.CS.SignError, ValueError, OSError, KeyError) as e:
            return {"content": [{"type": "text", "text": "Error: %s" % e}], "isError": True}
    raise LookupError(method)


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-V", "--version"):
        print("chlohen-pass-mcp " + VERSION); return
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n"); sys.stdout.flush(); continue
        if "id" not in msg:
            continue
        try:
            out = {"jsonrpc": "2.0", "id": msg["id"], "result": handle(msg)}
        except LookupError:
            out = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "Method not found"}}
        except Exception:
            traceback.print_exc(file=sys.stderr)
            out = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": "Internal error"}}
        sys.stdout.write(json.dumps(out) + "\n"); sys.stdout.flush()


if __name__ == "__main__":
    main()
