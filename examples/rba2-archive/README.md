# RBA2 — RoseByte archive format (spec rev 2.6, tools 2.6.4)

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
python3 rba2.py measure my-folder                     # bytes saved against gzip -9 and xz -9, on your own files
python3 rba2.py pack    my-folder  my.rba2 --strong   # smaller (LZMA2), slower; opens in 2.6+ readers
python3 rba2.py update-check                          # only when you run it: is there a newer version?
python3 run_tests.py && python3 test_chlohen.py && python3 test_chlohen_pq.py && python3 test_chlohen_sign.py   # 55 + 31 + 37 + 44 checks
```

Python 3.9+. Sealing (`--seal`, prompts for a passphrase) also needs `pip install cryptography`.

**New in 2.6.** Edited versions of a file are stored almost once: text is cut where its content
says, so an insertion moves only nearby cuts (41% smaller than before on two versions of a 6 MB
file). `--strong` tries LZMA2 per chunk too. `rba2 measure` prints a "Packed with RoseByte" line for
your own data, with gzip and xz beside it. `rba2 update-check` asks for the latest version only when
you run it; it sends nothing about you or your files. K-of-N approvers sign one statement with
`rba2 sign FILE --cosign FIRST.sig` (before 2.6, approvals made in different seconds did not combine).

**2.6.4.** A computer whose `cryptography` library is too old for ML-DSA (before 47; the `seal` extra allows 41) used to report valid signatures as forged ("INVALID signature"). It now says the library is missing (`no-mldsa`) and how to fix it; a test checks it. Found while checking an independent verifier's report.

**2.6.3.** The shorthand codec reads dictionaries whose entries carry extra fields; a test checks it. RoseByte saves bytes, not AI tokens: measured on 15 Dec 2026, shorthand text costs 15-55% more tokens (cl100k, o200k).

**2.6.2.** The package also installs a `rosebyte-rba2` command that starts the MCP server, so AI apps can run it from the MCP Registry (`uvx rosebyte-rba2`).

**2.6.1.** `rba2 --version` and `rba2-mcp --version` print the version; the MCP server reports its real version.

## RoseByte packs, ChloHen seals

RoseByte is the language that makes text and code small; **ChloHen** is the seal. A ChloHen key is
split into sections — any `need` of them rebuild it, fewer reveal nothing, and a forged or
mismatched section is refused. Seal an archive to the key's *public* file; only enough sections open it.

```bash
python3 rba2.py key new --sections 3 --need 2 --out team-key        # add --lock 3 to answer-lock section 3
python3 rba2.py pack  project/ project.rba2 --seal-to team-key/key.public.json
python3 rba2.py unpack project.rba2 restored/ --key team-key/section-1.json team-key/section-3.json
python3 rba2.py key check team-key/section-2.json team-key/section-3.json   # do these sections fit?
```

**Quantum-safe (ChloHen-PQ, spec 2.4).** Add `--pq` and the key becomes an X-Wing hybrid key
(ML-KEM-768 + X25519): opening needs both broken. Each section has a public commitment, so a forged
section is named, and `--holder X=NAME` records who holds each one. Give the public file with `--key`:

```bash
python3 rba2.py key new --pq --sections 5 --need 3 --holder 1=Vault --holder 2=CFO --out treasury-key
python3 rba2.py pack  vault/ vault.rba2 --seal-to treasury-key/key.public.json
python3 rba2.py unpack vault.rba2 restored/ --key treasury-key/key.public.json treasury-key/section-{1,3,5}.json
```

See [`CHLOHEN-PQ.md`](CHLOHEN-PQ.md) for the specification and its limits.

**Quantum-safe signatures (ChloHen-PQ Sign).** Sign any file (an archive, a release, a backup) with
ML-DSA-65, keep the signing key backed up K-of-N, and require K of N people to approve:

```
python rba2.py key new --sign --sections 3 --need 2 --out mykey
python rba2.py sign release.tar.gz --key mykey/key.public.json mykey/section-1.json mykey/section-2.json
python rba2.py checksig release.tar.gz release.tar.gz.sig --signer mykey/key.public.json
python rba2.py policy a/key.public.json b/key.public.json c/key.public.json --need 2 --out policy.json
python rba2.py checksig release.tar.gz a.sig c.sig --policy policy.json
```

See [`CHLOHEN-PQ-SIGN.md`](CHLOHEN-PQ-SIGN.md). It is not a blockchain signature scheme; the `suite` field leaves room for SLH-DSA and Zcash's Bonsai.

Uses: escrow (any 2 of 3 people), recovery (sections kept in different places), handing over an
archive that the sender can seal but not open, or a section locked behind a ChloHen puzzle answer.

## Install, browser and AI agents

- **pip:** `pip install rosebyte-rba2` (add `[seal]` for passphrase sealing) gives the `rba2` and `rba2-mcp` commands.
- **Browser:** open archives at https://jacknrose.co.uk/rba2 — nothing is uploaded.
- **MCP server for AI agents:** `rba2_mcp.py` (or `rba2-mcp` after pip install). Tools: `rba2_info`, `rba2_pack` (incl. `seal_to`),
  `rba2_list`, `rba2_verify`, `rba2_unpack`, `rba2_get` (incl. `key_sections`), `rba2_key_new`. It only touches files inside `RBA2_ROOT`, and never takes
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
so an archive never gives it away. Getting that dictionary needs a Full RoseByte licence: free and automatic
(jacknrose.co.uk/licence, or earn it in the ChloHen Challenge). Nothing in this folder is licensed material; `test-vectors/rbsd_demo.json`
is a tiny hand-written demo dictionary that is free to copy.

## Files

| File | |
|---|---|
| `RBA2-format-spec.md` | The specification (source of truth). |
| `rba2_reader_min.py` | ~100-line reader written only from the spec — the model to port (e.g. to C#). |
| `rba2.py` | Reference reader/writer. |
| `rbsd3.py` | Shorthand codec used for dictionary modes. |
| `chlohen_key.py` | ChloHen keys: split a key into sections, rebuild and check it; ChloHen-PQ (quantum-safe) keys and sealing. |
| `CHLOHEN-PQ.md` | ChloHen-PQ v1 specification: X-Wing keys, commitments, sealing, RBA2 spec 2.4. |
| `chlohen_sign.py`, `CHLOHEN-PQ-SIGN.md` | ChloHen-PQ Sign: ML-DSA-65 signatures, split signing keys, K-of-N approval policies and bundles. |
| `rba2_mcp.py` | MCP server (stdio) so AI agents can use RBA2 archives. |
| `run_tests.py` | Conformance suite: both readers, every vector, every refusal case. |
| `test_chlohen.py`, `test_chlohen_pq.py`, `test_mcp.py` | ChloHen key sealing (31 checks), ChloHen-PQ (37 checks, incl. the official X-Wing vectors) and MCP server (17 checks). `test_chlohen_sign.py`: ChloHen-PQ Sign (42 checks, incl. NIST ACVP ML-DSA-65 keyGen and sigVer). Browser: `browser/test_sign_browser.mjs` (33 checks, both directions against Python), `browser/test_backup_sign_e2e.mjs` (6). |
| `test-vectors/` | Fixed inputs and expected results, including archives a reader must refuse. On GitHub the binary archives are stored as `.rba2.b64`; the test suite decodes them. |

## Honest limits

- It shrinks text and code. Photos, video, ZIP, PDF and Office files are stored as they are.
- With no dictionary it is about as small as a good ZIP; the gain from a dictionary is modest.
- Sealed archives (passphrase or ChloHen key) hide file contents, not file names or sizes.
- Lossless and tested, including hostile inputs, but not independently audited.

**Licence:** the RBA2 tools, spec and tests in this folder are Apache-2.0 (see `LICENSE` and `NOTICE`).
The licensed RoseByte dictionary and the rest of the repository are not covered; see `COPYRIGHT.md`.

## In the browser: Seal & Send

[`browser/`](browser/) holds the dependency-free JavaScript behind <https://jacknrose.co.uk/seal> and <https://jacknrose.co.uk/rba2>: make ChloHen split keys, pack and seal files, share sections as short `CH1.` codes, and open archives, all in the page. Archives interoperate with the Python tools both ways (`node browser/test_browser.mjs`).
