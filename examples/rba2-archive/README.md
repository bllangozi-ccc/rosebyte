# RBA2 — RoseByte archive format (spec rev 2.2, tools 2.2.2)

A self-contained archive for text and code: open one file without unpacking the rest, big files
in chunks, a SHA-256 fingerprint on every file and chunk, duplicates stored once, and optional
sealing with your own passphrase. No server, network or account is needed to open an archive.

## Quick start

```bash
python3 rba2.py pack    my-folder  my.rba2            # archive a folder
python3 rba2.py list    my.rba2                       # what's inside
python3 rba2.py get     my.rba2  notes/todo.txt todo.txt   # one file, without unpacking the rest
python3 rba2.py unpack  my.rba2  restored/            # everything, checked byte for byte
python3 rba2.py verify  my.rba2                       # check without writing
python3 run_tests.py                                  # 45 conformance checks
```

Python 3.9+. Sealing (`--seal`, prompts for a passphrase) also needs `pip install cryptography`.

## Install, browser and AI agents

- **pip:** `pip install rosebyte-rba2` (add `[seal]` for passphrase sealing) gives the `rba2` and `rba2-mcp` commands.
- **Browser:** open archives at https://jacknrose.co.uk/rba2 — nothing is uploaded.
- **MCP server for AI agents:** `rba2_mcp.py` (or `rba2-mcp` after pip install). Tools: `rba2_info`, `rba2_pack`,
  `rba2_list`, `rba2_verify`, `rba2_unpack`, `rba2_get`. It only touches files inside `RBA2_ROOT`, and never takes
  passphrases as arguments (use `passphrase_env` to name an environment variable).

```json
{"mcpServers": {"rba2": {"command": "python3", "args": ["rba2_mcp.py"], "env": {"RBA2_ROOT": "/path/to/work"}}}}
```

## Dictionary modes

| Mode | Command | Opens |
|---|---|---|
| **none** (default) | `pack DIR out.rba2` | anywhere, forever |
| **embedded** | `pack DIR out.rba2 --dict my-dict.json` | anywhere, forever (the dictionary travels inside) |
| **external** | `pack DIR out.rba2 --dict my-dict.json --external` | only with that dictionary: `unpack … --dict my-dict.json` |

The licensed RoseByte dictionary can only be used **externally**: the writer refuses to embed it,
so an archive never gives it away. Getting that dictionary still needs a RoseByte licence
(jacknrose.co.uk/licence). Nothing in this folder is licensed material; `test-vectors/rbsd_demo.json`
is a tiny hand-written demo dictionary that is free to copy.

## Files

| File | |
|---|---|
| `RBA2-format-spec.md` | The specification (source of truth). |
| `rba2_reader_min.py` | ~100-line reader written only from the spec — the model to port (e.g. to C#). |
| `rba2.py` | Reference reader/writer. |
| `rbsd3.py` | Shorthand codec used for dictionary modes. |
| `rba2_mcp.py` | MCP server (stdio) so AI agents can use RBA2 archives. |
| `run_tests.py` | Conformance suite: both readers, every vector, every refusal case. |
| `test-vectors/` | Fixed inputs and expected results, including archives a reader must refuse. On GitHub the binary archives are stored as `.rba2.b64`; the test suite decodes them. |

## Honest limits

- It shrinks text and code. Photos, video, ZIP, PDF and Office files are stored as they are.
- With no dictionary it is about as small as a good ZIP; the gain from a dictionary is modest.
- Sealed archives hide file contents, not file names or sizes.
- Lossless and tested, including hostile inputs, but not independently audited.

**Licence:** the RBA2 tools, spec and tests in this folder are Apache-2.0 (see `LICENSE` and `NOTICE`).
The licensed RoseByte dictionary and the rest of the repository are not covered; see `COPYRIGHT.md`.
