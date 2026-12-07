#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""RoseByte RBA2 MCP server (stdio, JSON-RPC 2.0). No dependencies beyond rba2.py.

Lets AI agents pack, list, check and unpack RBA2 archives.

Safety:
  * Every path must stay inside RBA2_ROOT (default: the folder the server starts in).
  * Passphrases are never tool arguments (they would end up in transcripts): a tool names an
    environment variable with `passphrase_env`, and the server reads the passphrase from it.
  * Unpacking uses the reference reader's checks: unsafe paths are refused, and a file only
    appears once its fingerprint matches.

Run:   RBA2_ROOT=/path/to/work python3 rba2_mcp.py
MCP client config example:
  {"mcpServers": {"rba2": {"command": "python3", "args": ["/path/to/rba2_mcp.py"],
                           "env": {"RBA2_ROOT": "/path/to/work"}}}}
"""
import json, os, sys, traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rba2

PROTOCOL = "2025-06-18"
ROOT = Path(os.environ.get("RBA2_ROOT") or os.getcwd()).resolve()
INFO = {
    "format": "RBA2 (RoseByte archive), spec rev 2.2",
    "what": "Self-contained archive for text and code: single-file access, chunked big files, SHA-256 per file "
            "and chunk, dedup, optional passphrase sealing (scrypt + AES-256-GCM). Opens with no server or account.",
    "dictionary_modes": {"none": "default, plain DEFLATE", "embedded": "a shareable dictionary travels inside",
                         "external": "archive names its dictionary; opens only where it is held (licensed RoseByte dictionary)"},
    "spec": "https://github.com/bllangozi-ccc/rosebyte/tree/main/examples/rba2-archive",
    "viewer": "https://jacknrose.co.uk/rba2",
    "licence": "https://jacknrose.co.uk/licence",
    "root": str(ROOT),
}


def inside(p, must_exist=False):
    q = (ROOT / p).resolve() if not os.path.isabs(p) else Path(p).resolve()
    if q != ROOT and ROOT not in q.parents:
        raise rba2.RBAError("path is outside RBA2_ROOT: %s" % p)
    if must_exist and not q.exists():
        raise rba2.RBAError("not found: %s" % p)
    return q


def secret(args):
    name = args.get("passphrase_env")
    if not name:
        return None
    v = os.environ.get(str(name))
    if not v:
        raise rba2.RBAError("environment variable %s is not set" % name)
    return v


def opt_dict(args):
    return str(inside(args["dictionary"], True)) if args.get("dictionary") else None


S = {"type": "string"}
TOOLS = [
    {"name": "rba2_info", "description": "What RBA2 is, its dictionary modes, links, and the folder this server may use.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "rba2_pack", "description": "Archive a folder into a .rba2 file (inside RBA2_ROOT).",
     "inputSchema": {"type": "object", "required": ["source_dir", "archive"], "properties": {
         "source_dir": S, "archive": S,
         "dictionary": {"type": "string", "description": "optional dictionary JSON file"},
         "external": {"type": "boolean", "description": "name the dictionary instead of embedding it"},
         "chunk_size": {"type": "integer", "minimum": 16},
         "passphrase_env": {"type": "string", "description": "name of an environment variable holding a sealing passphrase"}}}},
    {"name": "rba2_list", "description": "List the files in a .rba2 archive (works on sealed archives too).",
     "inputSchema": {"type": "object", "required": ["archive"], "properties": {"archive": S}}},
    {"name": "rba2_verify", "description": "Check every chunk and file fingerprint without writing anything.",
     "inputSchema": {"type": "object", "required": ["archive"], "properties": {"archive": S, "dictionary": S, "passphrase_env": S}}},
    {"name": "rba2_unpack", "description": "Unpack a .rba2 archive into a folder; only verified files are written.",
     "inputSchema": {"type": "object", "required": ["archive", "dest_dir"], "properties": {"archive": S, "dest_dir": S, "dictionary": S, "passphrase_env": S}}},
    {"name": "rba2_get", "description": "Extract one file from a .rba2 archive without unpacking the rest.",
     "inputSchema": {"type": "object", "required": ["archive", "path", "out_file"], "properties": {
         "archive": S, "path": S, "out_file": S, "dictionary": S, "passphrase_env": S}}},
]


def call(name, a):
    if name == "rba2_info":
        return INFO
    if name == "rba2_pack":
        return rba2.pack(inside(a["source_dir"], True), inside(a["archive"]), opt_dict(a),
                         int(a.get("chunk_size") or rba2.DEFAULT_CHUNK), secret(a), external=bool(a.get("external")))
    if name == "rba2_list":
        return rba2.listing(inside(a["archive"], True))
    if name == "rba2_verify":
        return rba2.verify(inside(a["archive"], True), secret(a), opt_dict(a))
    if name == "rba2_unpack":
        return rba2.unpack(inside(a["archive"], True), inside(a["dest_dir"]), secret(a), opt_dict(a))
    if name == "rba2_get":
        out = inside(a["out_file"])
        data = rba2.extract_one(inside(a["archive"], True), a["path"], secret(a), opt_dict(a))
        out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(data)
        return {"path": a["path"], "bytes": len(data), "written": str(out)}
    raise rba2.RBAError("unknown tool: %s" % name)


def handle(msg):
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion") or PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "rba2", "title": "RoseByte RBA2 archives", "version": "2.2.2"},
                "instructions": "Pack, list, verify and unpack RBA2 archives inside RBA2_ROOT. Never put passphrases "
                                "in arguments; use passphrase_env."}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        try:
            res = call(params.get("name"), params.get("arguments") or {})
            return {"content": [{"type": "text", "text": json.dumps(res, indent=1, default=str)}], "isError": False}
        except (rba2.RBAError, ValueError, OSError, KeyError) as e:
            return {"content": [{"type": "text", "text": "Error: %s" % e}], "isError": True}
    raise LookupError(method)


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(out) + "\n"); sys.stdout.flush(); continue
        if "id" not in msg:                       # notification (e.g. notifications/initialized)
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
