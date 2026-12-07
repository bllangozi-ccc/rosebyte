# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""MCP server checks: handshake, every tool, sealing via env var, and refusal to leave RBA2_ROOT."""
import json, os, subprocess, sys, tempfile, shutil
from pathlib import Path
root = Path(tempfile.mkdtemp()); (root / "proj/src").mkdir(parents=True)
(root / "proj/src/app.py").write_text("def get_color(element_id):\n    return element_id\n" * 50)
(root / "proj/notes.txt").write_text("hello how are you\n" * 20)
env = dict(os.environ, RBA2_ROOT=str(root), MY_SEAL="correct horse battery staple")
p = subprocess.Popen([sys.executable, str(Path(__file__).resolve().parent / "rba2_mcp.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
n = [0]
def rpc(method, params=None, notify=False):
    msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not notify: n[0] += 1; msg["id"] = n[0]
    p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
    return None if notify else json.loads(p.stdout.readline())
res = []; ok = lambda l, c: (res.append(c), print(("PASS " if c else "FAIL ") + l))
r = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
ok("initialize -> " + r["result"]["serverInfo"]["name"], r["result"]["capabilities"]["tools"] is not None)
rpc("notifications/initialized", notify=True)
tools = [t["name"] for t in rpc("tools/list")["result"]["tools"]]; ok("tools/list: " + ", ".join(tools), len(tools) == 7)
c = lambda name, args: rpc("tools/call", {"name": name, "arguments": args})["result"]
r = c("rba2_pack", {"source_dir": "proj", "archive": "out/proj.rba2", "passphrase_env": "MY_SEAL"}); ok("pack sealed (passphrase from env)", not r["isError"] and '"sealed": true' in r["content"][0]["text"])
r = c("rba2_list", {"archive": "out/proj.rba2"}); ok("list works on sealed archive", not r["isError"] and "src/app.py" in r["content"][0]["text"])
r = c("rba2_verify", {"archive": "out/proj.rba2", "passphrase_env": "MY_SEAL"}); ok("verify with passphrase", '"bad": []' in r["content"][0]["text"])
r = c("rba2_verify", {"archive": "out/proj.rba2"}); ok("verify without passphrase reports files unreadable", '"ok": 0' in r["content"][0]["text"] or r["isError"])
r = c("rba2_get", {"archive": "out/proj.rba2", "path": "notes.txt", "out_file": "got/notes.txt", "passphrase_env": "MY_SEAL"})
ok("get one file", (root / "got/notes.txt").read_text() == (root / "proj/notes.txt").read_text())
r = c("rba2_unpack", {"archive": "out/proj.rba2", "dest_dir": "restored", "passphrase_env": "MY_SEAL"})
ok("unpack exact", (root / "restored/src/app.py").read_bytes() == (root / "proj/src/app.py").read_bytes())
r = c("rba2_pack", {"source_dir": "/etc", "archive": "x.rba2"}); ok("refuse reading outside root: " + r["content"][0]["text"][:45], r["isError"])
r = c("rba2_unpack", {"archive": "out/proj.rba2", "dest_dir": "../../tmp/escape", "passphrase_env": "MY_SEAL"}); ok("refuse writing outside root", r["isError"])
r = c("rba2_pack", {"source_dir": "proj", "archive": "y.rba2", "passphrase_env": "NOT_SET"}); ok("missing env var refused, nothing leaked", r["isError"] and "NOT_SET" in r["content"][0]["text"])
r = c("rba2_key_new", {"out_dir": "key", "sections": 3, "need": 2}); ok("rba2_key_new 2-of-3", not r["isError"] and '"need": 2' in r["content"][0]["text"])
r = c("rba2_pack", {"source_dir": "proj", "archive": "out/k.rba2", "seal_to": "key/key.public.json"}); ok("pack sealed to a ChloHen key", not r["isError"] and '"sealed": true' in r["content"][0]["text"])
r = c("rba2_unpack", {"archive": "out/k.rba2", "dest_dir": "k-out", "key_sections": ["key/section-1.json", "key/section-3.json"]})
ok("unpack with two key sections", not r["isError"] and (root / "k-out/src/app.py").read_bytes() == (root / "proj/src/app.py").read_bytes())
r = c("rba2_unpack", {"archive": "out/k.rba2", "dest_dir": "k-out2", "key_sections": ["key/section-2.json"]}); ok("refuse one key section", r["isError"])
r = c("rba2_unpack", {"archive": "out/k.rba2", "dest_dir": "k-out3", "key_sections": ["/etc/passwd", "key/section-1.json"]}); ok("refuse key section outside root", r["isError"])
ok("unknown method -> JSON-RPC error", rpc("nope/nope").get("error", {}).get("code") == -32601)
p.stdin.close(); p.wait(timeout=5); shutil.rmtree(root)
print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
