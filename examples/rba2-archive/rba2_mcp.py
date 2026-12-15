#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""RoseByte RBA2 MCP server (stdio, JSON-RPC 2.0). No dependencies beyond rba2.py (sealing needs `cryptography`).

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
import chlohen_key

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


def key_of(args):
    """Rebuild a ChloHen key from section files inside RBA2_ROOT. Answers for locked sections come
    only from the environment variable named by section_answer_env (one answer for all locked sections)."""
    paths = args.get("key_sections")
    if not paths:
        return None
    secs = [chlohen_key.load(inside(p, True)) for p in paths]
    ans = None
    if any(s.get("locked") for s in secs):
        name = args.get("section_answer_env")
        ans = os.environ.get(str(name)) if name else None
        if not ans:
            raise rba2.RBAError("a key section is locked: set section_answer_env to an environment variable holding its answer")
    k, _ = chlohen_key.rebuild(secs, {s["x"]: ans for s in secs if s.get("locked")})
    return k


def seal_to(args):
    if not args.get("seal_to"):
        return None
    pub = chlohen_key.load(inside(args["seal_to"], True))
    if pub.get("format") != chlohen_key.PUBLIC_FMT:
        raise rba2.RBAError("seal_to must be a ChloHen key.public.json")
    return bytes.fromhex(pub["public"])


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
         "passphrase_env": {"type": "string", "description": "name of an environment variable holding a sealing passphrase"},
         "seal_to": {"type": "string", "description": "a ChloHen key.public.json: seal so that only its key sections can open it"}}}},
    {"name": "rba2_list", "description": "List the files in a .rba2 archive (works on sealed archives too).",
     "inputSchema": {"type": "object", "required": ["archive"], "properties": {"archive": S}}},
    {"name": "rba2_verify", "description": "Check every chunk and file fingerprint without writing anything.",
     "inputSchema": {"type": "object", "required": ["archive"], "properties": {"archive": S, "dictionary": S, "passphrase_env": S, "key_sections": {"type": "array", "items": {"type": "string"}, "description": "ChloHen key section files (need-of-total)"}, "section_answer_env": {"type": "string", "description": "env var holding the answer for locked sections"}}}},
    {"name": "rba2_unpack", "description": "Unpack a .rba2 archive into a folder; only verified files are written.",
     "inputSchema": {"type": "object", "required": ["archive", "dest_dir"], "properties": {"archive": S, "dest_dir": S, "dictionary": S, "passphrase_env": S, "key_sections": {"type": "array", "items": {"type": "string"}, "description": "ChloHen key section files (need-of-total)"}, "section_answer_env": {"type": "string", "description": "env var holding the answer for locked sections"}}}},
    {"name": "rba2_get", "description": "Extract one file from a .rba2 archive without unpacking the rest.",
     "inputSchema": {"type": "object", "required": ["archive", "path", "out_file"], "properties": {
         "archive": S, "path": S, "out_file": S, "dictionary": S, "passphrase_env": S, "key_sections": {"type": "array", "items": {"type": "string"}, "description": "ChloHen key section files (need-of-total)"}, "section_answer_env": {"type": "string", "description": "env var holding the answer for locked sections"}}}},
    {"name": "rba2_key_new", "description": "Make a ChloHen key split into sections (any `need` of `sections` open what is sealed to it). Writes key.public.json and section files into out_dir.",
     "inputSchema": {"type": "object", "required": ["out_dir"], "properties": {
         "out_dir": S, "sections": {"type": "integer", "minimum": 1, "maximum": 255}, "need": {"type": "integer", "minimum": 1}}}},
]


def call(name, a):
    if name == "rba2_info":
        return INFO
    if name == "rba2_pack":
        return rba2.pack(inside(a["source_dir"], True), inside(a["archive"]), opt_dict(a),
                         int(a.get("chunk_size") or rba2.DEFAULT_CHUNK), secret(a), external=bool(a.get("external")), seal_to=seal_to(a))
    if name == "rba2_list":
        return rba2.listing(inside(a["archive"], True))
    if name == "rba2_verify":
        return rba2.verify(inside(a["archive"], True), secret(a), opt_dict(a), key_of(a))
    if name == "rba2_unpack":
        return rba2.unpack(inside(a["archive"], True), inside(a["dest_dir"]), secret(a), opt_dict(a), key_of(a))
    if name == "rba2_get":
        out = inside(a["out_file"])
        data = rba2.extract_one(inside(a["archive"], True), a["path"], secret(a), opt_dict(a), key_of(a))
        out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(data)
        return {"path": a["path"], "bytes": len(data), "written": str(out)}
    if name == "rba2_key_new":
        n, need = int(a.get("sections") or 3), int(a.get("need") or 2)
        pub, secs = chlohen_key.new_key(n, need)
        pubpath, paths = chlohen_key.write_key(inside(a["out_dir"]), pub, secs)
        return {"key": pub["key"], "need": need, "sections": n, "public": pubpath, "section_files": paths,
                "advice": "Give the sections to different people or places; seal with seal_to=" + pubpath}
    raise rba2.RBAError("unknown tool: %s" % name)


def handle(msg):
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion") or PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "rba2", "title": "RoseByte RBA2 archives", "version": rba2.TOOL_VERSION},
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
        except (rba2.RBAError, chlohen_key.KeyError_, ValueError, OSError, KeyError) as e:
            return {"content": [{"type": "text", "text": "Error: %s" % e}], "isError": True}
    raise LookupError(method)


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-V", "--version"):
        print("rba2-mcp " + rba2.TOOL_VERSION); return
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
