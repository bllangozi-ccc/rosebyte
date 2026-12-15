# RoseByte Archive v2 (RBA2) — format specification

Revision 2.4 · 2026‑12‑09 · status: draft for implementation review

This document is the **source of truth** for the RBA2 on‑disk format. `rba2.py` is the
reference implementation; `rba2_reader_min.py` is a second, independent reader written from
this document alone (it imports none of the reference code). Both agree on every test vector,
which is the evidence that this spec is complete enough to build a reader from.

---

## 0. What this is, and who owns which half

RBA2 is a **self‑contained, service‑free** archive format: an `.rba2` file opens with nothing but
a reader — no server, network or account. Each archive uses one of three **dictionary modes**:

- **none** (the default): plain DEFLATE, no dictionary. Opens anywhere, forever.
- **embedded**: a dictionary you are free to share travels inside the file (e.g. the public demo
  dictionary in `test-vectors/`). Opens anywhere, forever.
- **external**: the file names its dictionary by SHA‑256 but does not contain it. It opens only
  where that exact dictionary is held — for the licensed RoseByte dictionary, a licence holder.

**The licensed RoseByte dictionary is never embedded.** The reference writer refuses to embed it,
so archives can be shared without leaking it; the licence and passkey lock stays the only way to
that dictionary. This public bundle contains no licensed dictionary material.

**Project separation.** The RBA2 *format* and its reference codec are RoseByte's. A **C#
reader, Windows integration, and any measurement of savings on specific PCs belong to a
separate project (Quillon)** and are not claimed here. This spec exists so that side can be
built independently and checked against fixed vectors without trusting anything.

**Licence:** this specification and the RBA2 tools and tests are Apache‑2.0. The licensed RoseByte
dictionary is not covered (see NOTICE).

**RoseByte + ChloHen.** RoseByte is the *language*: it makes text and code small. ChloHen is the
*seal*: a key split into sections that only fit when genuine. RBA2 uses both — RoseByte to pack,
ChloHen to decide who can open (§8b, §8c).

**Good at:** text and code (source trees, logs, config, notes, chat history).
**Doesn't try to shrink:** already‑compressed or binary data (JPEG, MP4, ZIP, PDF, Office…),
which is stored verbatim because no lossless method meaningfully shrinks it.

---

## 1. Requirements and how each is met

| # | Requirement | How RBA2 meets it |
|---|---|---|
| 1 | Open one file without unpacking everything | Front **index** gives every chunk's offset and length; a reader seeks straight to one file's chunks (§9). |
| 2 | Store already‑compressed files as‑is | Per‑chunk method `store` (verbatim). Known‑compressed extensions and binary data are never recompressed. |
| 3 | Handle big files in pieces | Files are split into `chunk_size` pieces (default 8 MiB). Pack and unpack stream chunk by chunk; memory is bounded by chunk size, not file size (a 255 MiB file packs at ~111 MiB peak, most of it the dictionary tables). |
| 4 | A fingerprint for every file | SHA‑256 and length per **file** and per **chunk**. |
| 5 | A sealing layer that stays openable | Optional **AES‑256‑GCM** per chunk + **HMAC‑SHA256 over the index**, both keyed from the user's passphrase by **scrypt**. The key is never stored; RoseByte never holds it. The index stays readable, and random access works on sealed files. |
| 6 | A reader that can be matched byte‑for‑byte | This spec, `test-vectors/` (positive **and negative** vectors), and the spec‑only reader. |
| + | Duplicate data stored once | Identical chunks are stored once; later index entries point at the same bytes (§4). |

---

## 2. Conformance contract

- **A reader MUST** reproduce every file so its length and SHA‑256 match the index, and MUST
  **refuse** every archive in `test-vectors/negative/`. "Refuse" means: report an error, never
  write outside the destination, and never leave a file (or partial file) that failed its checks.
  Files that fully verified before the error may remain — as with ZIP — or the reader may roll
  them back; index‑level failures (paths, MAC, header) are caught before anything is written.
  Decoding is deterministic (standard DEFLATE inflate + table‑driven expansion,
  §7), so all conforming readers agree.
- **A writer MAY** produce different bytes from another writer for the same input: DEFLATE
  *compression* output is implementation‑defined (.NET `DeflateStream` and Python `zlib` differ,
  both valid). It must emit a structurally valid file with correct checksums.
- **The RBSD v3 shorthand transform is pure.** A writer that wants bit‑identical pre‑DEFLATE
  output must reproduce `shorten()` exactly (checked by `shorthand/vectors.json`). A writer may
  also skip RBSD and use only `store`/`d` — still a valid archive.

---

## 3. File layout (byte‑exact)

All integers are **little‑endian unsigned**. No padding.

```
offset        size      field
------------  --------  ------------------------------------------------------------
0             4         MAGIC        "RBA2" (52 42 41 32)
4             1         VERSION      0x02
5             1         FLAGS        bit0 = sealed. All other bits MUST be 0.
6             2         RESERVED     MUST be 00 00
8             4  u32    HLEN         length of HEADER_JSON
12            HLEN      HEADER_JSON  UTF‑8 JSON (§4). Plaintext even when sealed.
[sealed only] 32        INDEX_MAC    HMAC‑SHA256(mac_key, bytes[0 .. 12+HLEN))   (§8)
next          4  u32    DLEN         length of DICT_BLOB (0 for modes none and external)
next          DLEN      DICT_BLOB    raw‑DEFLATE dictionary, embedded mode only (§5)
next          rest      BODY         stored chunk blobs (§6, §8)
```

`body_off` = offset of the first BODY byte = `12 + HLEN + (32 if sealed) + 4 + DLEN`. Every
chunk `off` is relative to `body_off`. There is no trailer.

A reader MUST reject: wrong MAGIC, VERSION ≠ 2, unknown FLAGS bits, non‑zero RESERVED, a
header shorter than HLEN, or FLAGS bit0 disagreeing with `seal` being non‑null.

---

## 4. HEADER_JSON

One JSON object. The reference writer emits compact JSON with sorted keys; a reader MUST NOT
depend on whitespace or key order, and MUST ignore unknown keys. Real excerpt from
`decode/tree.rba2`:

```json
{
  "chunk_size": 8388608,
  "created": 0,
  "dict": { "method": "deflate-raw", "sha256": "8353f6b9…d58de33b",
            "usize": 1050888, "version": 3, "zsize": 178408 },
  "entries": [
    { "path": "src/util.py", "size": 111, "sha256": "<whole file>",
      "chunks": [ { "m": "sd", "off": 721, "len": 54, "usize": 111, "sha256": "<this chunk>" } ] },
    { "path": "src/util_copy.py", "size": 111, "sha256": "<same>",
      "chunks": [ { "m": "sd", "off": 721, "len": 54, "usize": 111, "sha256": "<same>" } ] }
  ],
  "format": "RBA2",
  "seal": null,
  "spec": "2.1"
}
```

- `dict` — `null` (mode none: no chunk may use `sd`, and DLEN MUST be 0), or an object with
  `method` `"deflate-raw"` (embedded; DLEN > 0) or `"external"` (DLEN MUST be 0).
- `dict.sha256` — SHA‑256 of the **uncompressed** dictionary; a reader MUST check it, whether the
  dictionary came from DICT_BLOB or from a file the user supplied.
- `created` — Unix seconds, informational, covered by no check (0 in the vectors).
- `entries[].path` — relative, `/`‑separated. A reader MUST refuse an archive whose index has a
  path that is empty, starts with `/`, contains `\`, `:` or NUL, or has an empty, `.` or `..`
  component — and MUST check this for the **whole index before writing anything**. When
  writing, it MUST also ensure the resolved target stays inside the destination (this catches a
  symlink already present in the destination).
- `entries[].size`/`sha256` — whole original file. An empty file has one chunk with `usize` 0.
- `chunks[]` — in file order. `m` ∈ {`store`,`d`,`sd`}. `off`/`len` locate the **stored** bytes
  in BODY; `usize` and `sha256` describe the chunk's **original** bytes. `n` (sealed only) is
  the chunk's nonce counter (§8).
- **Dedup:** several chunk records (in the same or different files) MAY point at the same
  `off`/`len`, as `util.py` and `util_copy.py` do above. A reader needs no special handling — it
  just reads those bytes again.

---

## 5. Dictionary block

**Embedded:** `DICT_BLOB` is the dictionary JSON compressed with **raw DEFLATE** (RFC 1951, no
zlib/gzip wrapper; zlib `wbits=-15`; .NET `DeflateStream`). Inflate, check `dict.sha256`, parse.

**External:** DLEN is 0. The reader asks the user (or a licensed component) for a dictionary file,
checks its SHA‑256 against `dict.sha256`, and refuses on mismatch or absence. A reader MUST NOT
fetch a dictionary from the network on its own.

**None:** DLEN is 0 and `dict` is null; every chunk is `store` or `d`.

The licensed RoseByte dictionary (v3, SHA‑256 `8353f6b9…de33b`) may only ever appear as
*external*. The paragraph below describes it so external archives can be identified; its
contents are not part of this specification.

Licensed dictionary RBSD v3: 1 050 888 bytes, SHA‑256
`8353f6b9abbb1625b3f1f7aa96c05535806cecc5561c20242809115bd58de33b`. A reader can skip loading any
dictionary when the files it extracts have no `sd` chunks.

---

## 6. Chunk methods

| `m` | stored bytes (before sealing) | to recover the original chunk |
|-----|------|------|
| `store` | the original bytes | use as‑is |
| `d` | raw‑DEFLATE of the original | inflate |
| `sd` | raw‑DEFLATE of the RBSD v3 shorthand (UTF‑8) of the original | inflate → UTF‑8 decode → expand (§7) → UTF‑8 encode |
| `x` (2.6) | raw LZMA2 (preset 9, no container) of the original | LZMA2‑decompress |
| `sx` (2.6) | raw LZMA2 of the RBSD v3 shorthand (UTF‑8) of the original | LZMA2‑decompress → UTF‑8 decode → expand (§7) → UTF‑8 encode |

After decoding, a reader MUST check length == `usize` and SHA‑256 == `sha256`. Writers choose
per chunk: `store` for compressed/binary data; for text, whichever of `sd`/`d` is smaller than
`store` and decodes back exactly, else `store`. For `sd`, a writer MUST cut text chunks on UTF‑8
character boundaries so each chunk decodes on its own.

**2.6.** `x` and `sx` appear only in archives packed with `--strong`; such archives set `spec` to `2.6`,
and readers older than 2.6 refuse them with "unknown chunk method". Without `--strong` a 2.6 writer
emits only `store`/`d`/`sd`, so its archives open in every 2.2+ reader, including the browser viewer.

**Content‑defined cuts (2.6, writer behaviour, no format change).** A 2.6 writer cuts text files
where the content says so rather than every `chunk_size` bytes: after a line end, once the piece is at
least 64 KiB, when the CRC‑32 of that line and the line before falls below a threshold set for an
average piece of 256 KiB; never above `chunk_size`, and never inside a UTF‑8 character. An insertion
near the start of a file then moves only nearby cuts, so a second version of a file shares almost every
chunk with the first and dedup stores it once. Readers need nothing new: each chunk carries its own
`usize` and `sha256`, and `chunk_size` is only the largest piece a writer will make.

---

## 7. RBSD v3 expansion (`sd` decoding)

### 7.1 Tables
The dictionary JSON has arrays `words`, `snippets`, `phrases`; each element is `[text, code]`
or an object (`{w,c}`, `{s,c}`, `{p,c}`). Build:
- `snip`: code → text, from `snippets`.
- `codes`: code → text, from `words` and `phrases` (one shared space).

### 7.2 Algorithm
Scan left to right:
1. Not `~`: copy everything up to the next `~` (or the end).
2. `~~` → a literal `~`; advance 2.
3. `~` + ASCII digit + ASCII letter/digit → 3‑char snippet; look up the 2 chars in `snip`; advance 3.
4. `~_` + 2 ASCII letters/digits → 4‑char snippet; look up `"_"+2 chars` in `snip`; advance 4.
5. Otherwise `~` + the **maximal** run of ASCII letters/digits → look up in `codes`; advance past it.

Any code not in its table is a hard error: the archive is corrupt or the dictionary is wrong.
This is a strict superset of RBSD v1/v2 (they never emit `~_`, and every old code keeps its
meaning), so the same five rules decode all three versions.

### 7.3 Examples (demo dictionary, from `shorthand/vectors.json`)
```
"if err != nil {"            -> "~QQa"                   phrase code
"def get_color(element_id):" -> "def get_~Qh(~Qf_id):"   word codes inside snake_case
"    self.value = 0"         -> "~9a~9e~Qe~9c0"          snippet codes
literal "~"                  -> "~~"
```

---

## 8. Sealing (optional, user‑held key)

`seal` when FLAGS bit0 is set:
```json
{ "alg": "AES-256-GCM", "kdf": "scrypt", "mac": "HMAC-SHA256",
  "N": 32768, "r": 8, "p": 1, "salt": "<16 bytes hex>", "nonce8": "<8 bytes hex>" }
```

1. **Keys.** `km = scrypt(passphrase UTF‑8, salt, N, r, p, dkLen = 64)`;
   `enc_key = km[0:32]`, `mac_key = km[32:64]`. scrypt at N=2^15, r=8 needs ~33 MiB, so allow
   ≥ 64 MiB. The passphrase and keys are never stored.
2. **Index authentication.** `INDEX_MAC = HMAC‑SHA256(mac_key, bytes 0 .. 12+HLEN)` — the
   prelude **and** the exact HEADER_JSON bytes on disk. A reader MUST verify it (constant‑time
   compare) **before trusting the index**. A wrong passphrase, or any edit to paths, sizes,
   offsets, flags or seal parameters, fails here — before anything is written.
3. **Chunk encryption.** Stored bytes = `AES‑256‑GCM(enc_key, nonce, plaintext, aad)` =
   ciphertext ‖ 16‑byte tag (so `len` = unsealed length + 16).
   - `nonce` (12 bytes) = `nonce8` ‖ big‑endian uint32 `n`, where `n` is the chunk record's
     `n` field. The writer gives each **distinct stored chunk** the next counter value from 0.
   - `aad` = the 32 raw bytes of the chunk's `sha256`.
   - Dedup under sealing is safe: a repeated chunk reuses the same stored bytes *and* the same
     `n`, so no nonce is ever used with two different plaintexts. A writer MUST NOT emit more
     than 2^32 distinct sealed chunks per archive.
4. **Visible without the passphrase:** the index (names, sizes, chunk layout) — tamper‑evident,
   but not hidden. File **contents** are confidential.

---

## 8b. Sealing to a ChloHen key (rev 2.3)

Instead of a passphrase, an archive can be sealed **to a public key**. Anyone holding the public
key file can seal; only the matching private key can open. With §8c the private key exists only
as **sections**, so opening needs `need` of `total` sections (for example any 2 of 3 people).

`seal` for a key seal:
```json
{ "alg": "AES-256-GCM", "kdf": "x25519-hkdf-sha256", "mac": "HMAC-SHA256",
  "key": "<16 hex: key fingerprint>", "public": "<32 bytes hex: Y>",
  "eph": "<32 bytes hex: ephemeral public key>", "salt": "<16 bytes hex>", "nonce8": "<8 bytes hex>" }
```

1. **Writer:** make a fresh X25519 key pair (e, E). `shared = X25519(e, Y)`.
   `km = HKDF‑SHA256(ikm = shared, salt = salt, info = "RBA2 seal x25519 v1|" ‖ E ‖ Y, length = 64)`.
   `enc_key = km[0:32]`, `mac_key = km[32:64]`. The ephemeral private key is discarded.
2. **Reader:** with private key k, check `X25519(k, basepoint) == Y` (else: "sealed to a different
   key"), compute `shared = X25519(k, E)` and the same HKDF. Everything after that — INDEX_MAC,
   per‑chunk AES‑256‑GCM, nonces, AAD, dedup — is exactly §8 steps 2–4.
3. `header.spec` is `"2.3"` for key‑sealed archives. A reader that does not know this `kdf` MUST
   refuse ("unknown seal type"), never guess.

## 8c. ChloHen key sections (rev 2.3)

A ChloHen key is an X25519 private key k hidden as the start of a secret curve: k = f(0) for a
random polynomial over GF(256) (one polynomial per byte, field polynomial 0x11b, generator 3).
Each **section** is a point (x, f(x)) for x = 1…total. Any `need` sections rebuild k by Lagrange
interpolation at 0; fewer than `need` reveal nothing about k. The full key is never written to disk.

`key.public.json` (share freely):
```json
{ "format": "chlohen-public-1", "key": "<fingerprint>", "public": "<Y hex>", "need": 2, "total": 3, "created": 0 }
```
`section-<x>.json` (keep secret, keep apart):
```json
{ "format": "chlohen-section-1", "key": "<fingerprint>", "public": "<Y hex>", "x": 1, "need": 2, "total": 3,
  "locked": false, "y": "<32 bytes hex>" }
```
A **locked** section has `"locked": true`, an optional clear‑text `hint`, and instead of `y`:
`salt` (16 B), `nonce` (12 B) and `ct` = AES‑256‑GCM(key = scrypt(answer, salt, N=2^15, r=8, p=1,
dkLen=32), nonce, y, aad = "chlohen-section-1|<key>|<x>|<need>|<total>").

- **Fingerprint:** `key = first 16 hex of SHA‑256("chlohen-key-1|" ‖ Y)`.
- **Rebuilding (MUST):** all sections share `key`, `public`, `need`, `total`; at least `need`
  *distinct* x; unlock locked sections; interpolate; then **check that the derived public key
  equals Y**. Pieces only fit when genuine: a forged, altered or mismatched section fails this
  check and MUST be refused.
- **Why ChloHen:** this is the same construction as the ChloHen challenge (a secret split into
  sections, each won or held separately, bound so that only genuine pieces fit) and as the split
  master key that signs the RoseByte dictionary. RBA2 makes it usable for your own files: escrow
  (any 2 of 3 people), recovery (sections kept in different places), or a puzzle‑locked section.

## 8d. Quantum‑safe sealing to a ChloHen‑PQ key (rev 2.4)

A writer MAY seal to a ChloHen‑PQ public key instead (`"kdf":"xwing-hkdf-sha256"`, `header.spec`
`"2.4"`): the X25519 exchange of §8b is replaced by the X‑Wing hybrid KEM (ML‑KEM‑768 + X25519,
draft‑connolly‑cfrg‑xwing‑kem‑11), so opening needs both broken. Seal header, key derivation, key
files, commitments and vectors are specified in [`CHLOHEN-PQ.md`](CHLOHEN-PQ.md) §7; the chunk
encryption and the index HMAC are those of §8. A reader that does not know this `kdf` MUST refuse.

## 9. Random access to one file

1. Read the prelude and HEADER_JSON; if sealed, read INDEX_MAC, derive keys, verify. Read DLEN
   and note `dict_off` and `body_off`; load the dictionary only if a needed chunk is `sd`.
2. Find the entry by `path`. For each chunk: seek `body_off + off`, read `len`; if sealed,
   GCM‑decrypt with its `n`; decode by `m`; check `usize` and `sha256`.
3. Check the file's total length and SHA‑256.

Nothing else is read. Byte‑range reads touch only the chunks covering the range.

---

## 10. Test vectors (`test-vectors/`)

All archives are written with `created: 0`; the sealed one also uses a fixed salt/nonce so it is
reproducible (real archives use fresh random values). On GitHub the binary `.rba2` files are
stored as base64 (`.rba2.b64`); `run_tests.py` decodes them automatically.

- `rbsd_demo.json` — a tiny, hand‑written **public demo dictionary** (about 35 entries, free to
  copy, unrelated to the licensed one), used by the `sd` vectors.
- `fixtures/tree/` — 8 input files: Go, Python, a long Python file, an exact **duplicate**
  (dedup), prose with a literal `~`, multibyte **UTF‑8**, a **binary** file, an **empty** file.
- `decode/` + `decode/expected.json`:
  `tree.rba2` (no dictionary, 8 MiB chunks) · `tree-chunked.rba2` (no dictionary, 64‑byte chunks)
  · `tree-demo-dict.rba2` (demo dictionary embedded) · `tree-external-dict.rba2` (demo dictionary
  external: open it with `--dict test-vectors/rbsd_demo.json`; without it, or with any other file,
  a reader MUST refuse).
- `sealed/tree.sealed.rba2` + `sealed/expected.json` — passphrase `correct horse battery staple`,
  demo dictionary, 64‑byte chunks. Any other passphrase MUST be refused before writing.
- `negative/` — six archives a reader MUST refuse: path traversal, absolute path, sealed index
  with two names swapped (caught by INDEX_MAC), one flipped body byte, truncated file, wrong magic.
- `shorthand/vectors.json` — text → exact shorthand with the demo dictionary.
- `chlohen/` (rev 2.3) — a throwaway **test** ChloHen key, 2 of 3, section 3 locked with the answer
  `rose` (hint "a flower"); `tree.keysealed.rba2` sealed to it with a fixed ephemeral key, salt and
  nonce; `expected.json` (open with sections 1 + 3, file hashes, refusal cases); and
  `negative-forged-section.json`, which MUST be refused. `test_chlohen.py` runs them (31 checks).

Run everything: `python3 run_tests.py` (reference reader and spec‑only reader, 45 checks).

## 11. C# reader notes

`rba2_reader_min.py` (~90 lines) is the shortest model to port; it follows §3–§9 in order and supports all three dictionary modes.

- Little‑endian: `BinaryPrimitives.ReadUInt32LittleEndian`. JSON: `System.Text.Json`.
- Raw DEFLATE: `DeflateStream(..., CompressionMode.Decompress)` — not `GZipStream`/`ZLibStream`.
- SHA‑256: `SHA256`. HMAC: `HMACSHA256`; compare with `CryptographicOperations.FixedTimeEquals`.
- AES‑GCM: `AesGcm` (12‑byte nonce, 16‑byte tag at the end of the stored bytes).
- scrypt is not in the .NET class library: use a vetted implementation (a maintained scrypt
  package, or libsodium's low‑level scrypt) and check it against the sealed vector.
- X25519 and HKDF (§8b): .NET 8 has `HKDF` but no X25519 in the class library; use a vetted
  library (e.g. libsodium `crypto_scalarmult`, or BouncyCastle `X25519Agreement`) and check it
  against `test-vectors/chlohen/`. GF(256) interpolation (§8c) is ~20 lines; port it from
  `chlohen_key.py`.
- Paths: map `/` to the platform separator only after the §4 checks. Windows also forbids
  names like `CON`/`NUL` and trailing dots/spaces, so a Windows reader should reject those too.

---

## 12. Honest limits

- The index (file names, sizes) is authenticated but **not hidden** when sealed. If names
  themselves are sensitive, v2 sealing does not protect them; a metadata‑hiding flag is future work.
- Empty directories, timestamps, permissions and symlinks are not stored (symlinks are skipped
  on pack by design).
- Lossless and checksum‑verified, with negative tests — but **not independently audited**.
  Compression figures come from text/code corpora, not from any particular real archive.
- Frozen layout: extensions come only via new `m` values, new FLAGS bits, or new header keys
  (ignored by old readers) — never by changing existing fields.

---

## 13. Changelog

- **2.6**: content‑defined cuts for text (writer only; an edited second version of a 6 MB file is
  stored mostly once: 41% smaller than fixed cuts in our test); optional `--strong` LZMA2 chunks
  `x`/`sx` (about a fifth smaller than DEFLATE, slower to pack; spec `2.6`); `rba2 measure` (bytes saved
  against gzip -9 and xz -9 on your own files); opt‑in `rba2 update-check`; `rba2 sign --cosign` so
  K‑of‑N approvers sign one statement. Every earlier archive opens unchanged.

- **2.4**: quantum‑safe sealing to a ChloHen‑PQ key (X‑Wing: ML‑KEM‑768 + X25519, §8d,
  `CHLOHEN-PQ.md`); share commitments that name a forged section; holder labels for tracing;
  `rba2 key new --pq`; browser support (`browser/chlohenpq.js`). Every 2.2 and 2.3 archive is unchanged.

- **2.3**: sealing to a public key (X25519 + HKDF‑SHA256, §8b); ChloHen key sections — a private
  key split into `need`‑of‑`total` sections, optionally answer‑locked, with a genuineness check
  (§8c); `rba2 key new/check`, `--seal-to`, `--key`; MCP tools; browser viewer support; vectors.
  Passphrase seals and every 2.2 archive are unchanged.

- **2.2**: dictionary modes — none (default), embedded, external; `dict` may be `null`; DLEN may be
  0; the licensed RoseByte dictionary can only be external (writer refuses to embed it). Public
  demo dictionary; all vectors regenerated with no licensed material; external‑dictionary vectors.

- **2.1** (this): INDEX_MAC (HMAC‑SHA256 over prelude + index) when sealed; scrypt yields 64
  bytes (encryption + MAC keys); explicit per‑chunk nonce counter `n` replaces the derived global
  index; chunk dedup; mandatory reader checks for unsafe paths, reserved bits, lengths and
  destination escape; negative test vectors; independent spec‑only reader; streaming pack
  (body no longer held in memory); atomic writes (`.part` then rename).
- **2.0**: chunked front index, store‑as‑is, per‑chunk/per‑file SHA‑256, AES‑256‑GCM sealing,
  raw DEFLATE. Superseded: the first review bundle shipped 2.0, which lacked path checks and index
  authentication. Discard 2.0 vectors; 2.1 readers don't open 2.0 files.
- **RBA1**: whole‑file blobs, gzip dictionary, no chunking or sealing. Convert by unpack + repack.
