#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""RoseByte archive v2 (RBA2) - reference implementation, spec revision 2.2.

A .rba2 file is a self-contained archive: no server, no network, no account needed to open it.
Dictionary modes: none (default, plain DEFLATE), embedded (a dictionary you may share travels
inside the file), or external (the file only names a dictionary by its SHA-256; the reader must
hold that dictionary - e.g. a RoseByte licence holder). The licensed RoseByte dictionary can
never be embedded: the writer refuses, so archives can be shared without leaking it.
RBA2-format-spec.md is the source of truth; where this code and the spec disagree, the spec wins.

  1 random access      front index: every chunk's offset+length; seek straight to one file
  2 store-as-is        compressed/binary chunks copied verbatim, never recompressed
  3 big files          streamed in chunks; neither pack nor unpack holds a whole file in RAM
  4 fingerprints       sha256 per file and per chunk
  5 user-held sealing  scrypt -> AES-256-GCM per chunk + HMAC-SHA256 over the index; key never stored
  6 independent reader spec + test vectors (+ rba2_reader_min.py, written from the spec alone)
  + dedup              identical chunks are stored once and referenced again
  + safety             unsafe paths rejected; symlinks never followed; files are written to
                       .part and renamed only after their checksum passes

  python3 rba2.py key new --sections 3 --need 2 --out KEYDIR [--lock 3]   (ChloHen key, split into sections)
  python3 rba2.py pack    SRC_DIR  out.rba2  [--chunk N] [--seal | --seal-to KEYDIR/key.public.json] [--dict FILE [--external]]
  python3 rba2.py unpack  out.rba2  DEST_DIR [--seal | --key SECTION SECTION ...] [--dict FILE]
  python3 rba2.py verify  out.rba2            [--seal | --key SECTION ...] [--dict FILE]
  python3 rba2.py get     out.rba2  PATH  OUTFILE [--seal | --key SECTION ...] [--dict FILE]   (one file, random access)
  python3 rba2.py list    out.rba2
--seal prompts for the passphrase on the terminal (never on the command line, never logged).
--seal-to seals to a ChloHen public key: anyone holding the public file can seal, only `need` sections can open.
"""
import sys, os, json, zlib, lzma, hashlib, hmac, struct, argparse, time, getpass, tempfile, shutil
from pathlib import Path, PurePosixPath

try:
    from . import rbsd3, chlohen_key, chlohen_sign                   # installed package
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rbsd3, chlohen_key, chlohen_sign                          # run from a folder

MAGIC, VERSION = b"RBA2", 2
TOOL_VERSION = "2.6.3"
UPDATE_URL = "https://jacknrose.co.uk/downloads/rba2-latest.json"
FLAG_SEALED = 0x01
PRELUDE = 12                                                      # magic4 ver1 flags1 rsv2 hlen4
DEFAULT_CHUNK = 8 * 1024 * 1024
SCRYPT = dict(n=2 ** 15, r=8, p=1)
SCRYPT_MAXMEM = 1 << 26                                           # 64 MiB (scrypt needs ~33 MiB)
# Licensed dictionaries: never embedded in an archive (use --external). Listed by SHA-256 only.
PROTECTED_DICT_SHA256 = {"8353f6b9abbb1625b3f1f7aa96c05535806cecc5561c20242809115bd58de33b"}

SKIP_COMPRESS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic",
                 ".mp3", ".aac", ".ogg", ".flac", ".m4a", ".wav", ".mp4", ".m4v", ".mov",
                 ".mkv", ".webm", ".avi", ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst",
                 ".br", ".lz4", ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
                 ".jar", ".apk", ".wasm", ".woff", ".woff2", ".ico", ".dmg", ".pkg", ".deb"}


class RBAError(Exception):
    pass


# ---- raw DEFLATE (RFC 1951, zlib wbits=-15) == .NET DeflateStream -----------------------------
def _deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


def _inflate(b):
    return zlib.decompress(b, -15)


def _is_text(path, head):
    if path.suffix.lower() in SKIP_COMPRESS or b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as e:                               # a char cut at the 8 KiB edge is fine
        return e.reason == "unexpected end of data"


def _utf8_safe_cut(buf):
    """Length of buf without a trailing incomplete UTF-8 character (so each chunk is valid UTF-8)."""
    i, k = len(buf) - 1, 0
    while i >= 0 and k < 3 and (buf[i] & 0xC0) == 0x80:
        i -= 1; k += 1
    if i < 0:
        return len(buf)
    lead = buf[i]
    need = 1 if lead < 0x80 else 2 if lead >> 5 == 6 else 3 if lead >> 4 == 14 else 4 if lead >> 3 == 30 else 1
    return i if len(buf) - i < need else len(buf)


def safe_relpath(p):
    """Spec §4: relative, '/'-separated, no '..'/'.'/empty parts, no root, drive, '\\' or NUL."""
    if not isinstance(p, str) or not p or "\\" in p or "\x00" in p or ":" in p:
        raise RBAError("unsafe path in archive: %r" % (p,))
    if p.startswith("/") or any(part in ("", ".", "..") for part in p.split("/")):
        raise RBAError("unsafe path in archive: %r" % (p,))
    return PurePosixPath(p)


# ---- chunk codec ------------------------------------------------------------------------------
# ---- LZMA2 for --strong archives (2.6): about a fifth smaller than DEFLATE on text and code, slower to pack.
LZMA2 = [{"id": lzma.FILTER_LZMA2, "preset": 9}]


def _xz(b):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=LZMA2)


def _unxz(b):
    return lzma.decompress(b, format=lzma.FORMAT_RAW, filters=LZMA2)


def _decode_chunk(m, blob, d):
    if m == "x":
        return _unxz(blob)
    if m == "sx":
        return rbsd3.expand(_unxz(blob).decode("utf-8"), d).encode("utf-8")
    if m == "sd":
        return rbsd3.expand(_inflate(blob).decode("utf-8"), d).encode("utf-8")
    if m == "d":
        return _inflate(blob)
    if m == "store":
        return blob
    raise RBAError("unknown chunk method %r" % (m,))


# ---- content-defined cuts for text (2.6) -------------------------------------------------------
# A text file is cut where its content says so, not every chunk_size bytes: after a line whose CRC-32 (with the line
# before it) falls below a threshold, once the piece is at least CDC_MIN bytes. An insertion near the start of a file
# then moves only the cuts around it, so a second version of a file shares almost every chunk with the first and is
# stored once (dedup). Readers need nothing new: every chunk already carries its own usize and sha256.
CDC_MIN, CDC_AVG = 64 * 1024, 256 * 1024


def _cdc_cut(buf, eof, max_size):
    """Where to cut the next text piece in buf (bytes). Returns a length, always on a line end when one exists."""
    if len(buf) <= CDC_MIN:
        return len(buf) if eof else 0
    # one cut per CDC_AVG bytes on average, whatever the line length
    nl = buf.count(b"\n", 0, min(len(buf), CDC_MIN)) or 1
    thresh = min(0xFFFFFFFF, int(0x100000000 * (CDC_MIN / nl) / max(1, CDC_AVG - CDC_MIN)))
    prev = buf.rfind(b"\n", 0, CDC_MIN) + 1
    i = buf.find(b"\n", CDC_MIN)
    while i != -1 and i + 1 <= max_size:
        line_start = buf.rfind(b"\n", 0, i) + 1
        if zlib.crc32(buf[prev:i]) < thresh:
            return i + 1
        prev = line_start
        i = buf.find(b"\n", i + 1)
    if eof and len(buf) <= max_size:
        return len(buf)
    last = buf.rfind(b"\n", 0, max_size)
    if last >= CDC_MIN:
        return last + 1
    return _utf8_safe_cut(buf[:max_size]) or min(len(buf), max_size)   # no line end: never split a character


def _encode_chunk(src, is_text, d, strong=False):
    m, blob = "store", src
    if is_text and src:
        try:
            short = rbsd3.shorten(src.decode("utf-8"), d).encode("utf-8")
        except UnicodeDecodeError:
            return _encode_chunk_plain(src, is_text, strong)
        cands = [("sd", _deflate(short)), ("d", _deflate(src))]
        if strong:
            cands += [("sx", _xz(short)), ("x", _xz(src))]
        for cm, cb in cands:
            if len(cb) < len(blob) and _decode_chunk(cm, cb, d) == src:
                m, blob = cm, cb
    return m, blob


def _encode_chunk_plain(src, is_text=False, strong=False):
    """No dictionary: the smallest of DEFLATE (and LZMA2 with --strong), else store."""
    m, blob = "store", src
    if src:
        cands = [("d", _deflate(src))] + ([("x", _xz(src))] if strong else [])
        for cm, cb in cands:
            if len(cb) < len(blob) and _decode_chunk(cm, cb, None) == src:
                m, blob = cm, cb
    return m, blob


# ---- sealing ----------------------------------------------------------------------------------
SEAL_X25519 = "x25519-hkdf-sha256"
SEAL_XWING = "xwing-hkdf-sha256"          # ChloHen-PQ: ML-KEM-768 + X25519 hybrid (spec 2.4)


def _xwing_keys(ss, salt, ct, fp):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    km = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
              info=b"RBA2 seal xwing v1|" + hashlib.sha256(ct).digest() + fp.encode()).derive(ss)
    return km[:32], km[32:]


def _x25519_keys(shared, salt, eph, Y):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    km = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=b"RBA2 seal x25519 v1|" + eph + Y).derive(shared)
    return km[:32], km[32:]


def _raw_pub(pubkey):
    from cryptography.hazmat.primitives import serialization
    return pubkey.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _keys(passphrase, salt, n, r, p):
    km = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=64, maxmem=SCRYPT_MAXMEM)
    return km[:32], km[32:]                                       # (AES-256-GCM key, HMAC-SHA256 key)


def _nonce(nonce8, n):
    return nonce8 + struct.pack(">I", n)


def _aesgcm(key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


# ---- pack -------------------------------------------------------------------------------------
def _walk(src):
    """Regular files only, sorted by archive path; symlinks (files or directories) never followed."""
    out = []
    for root, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(root, x))]
        for f in files:
            fp = Path(root) / f
            if not fp.is_symlink() and fp.is_file():
                out.append(fp)
    return sorted(out, key=lambda p: str(p.relative_to(src)).replace(os.sep, "/"))


def pack(src, out, dictfile=None, chunk_size=DEFAULT_CHUNK, seal_pass=None, _fixed_seal=None, created=None, external=False,
         seal_to=None, cdc=True, strong=False):
    """seal_pass: passphrase seal. seal_to: 32-byte X25519 public key (a ChloHen key) to seal to."""
    if chunk_size < 16:
        raise RBAError("chunk size must be at least 16 bytes")
    d, dict_hdr, dz = None, None, b""
    if dictfile:
        raw_dict = Path(dictfile).read_bytes()
        meta = json.loads(raw_dict)
        dsha = hashlib.sha256(raw_dict).hexdigest()
        if dsha in PROTECTED_DICT_SHA256 and not external:
            raise RBAError("this is a licensed dictionary: it cannot be embedded. Use --external "
                           "(the archive then opens only where that dictionary is held).")
        d = rbsd3.build(meta)
        dict_hdr = {"version": meta.get("version"), "usize": len(raw_dict), "sha256": dsha}
        if external:
            dict_hdr["method"] = "external"
        else:
            dz = _deflate(raw_dict)
            dict_hdr.update({"method": "deflate-raw", "zsize": len(dz)})
    src, out = Path(src), Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)

    seal_hdr = gcm = mac_key = nonce8 = None
    if seal_pass is not None and seal_to is not None:
        raise RBAError("choose one seal: a passphrase or a key, not both")
    if seal_to is not None and len(bytes(seal_to)) == chlohen_key.XWING_PK:
        pkq = bytes(seal_to); fpq = chlohen_key.pq_fingerprint(pkq)
        salt = _fixed_seal["salt"] if _fixed_seal else os.urandom(16)
        nonce8 = _fixed_seal["nonce8"] if _fixed_seal else os.urandom(8)
        kct, ss = _fixed_seal["ct_ss"] if _fixed_seal else chlohen_key.xwing_encaps(pkq)
        enc_key, mac_key = _xwing_keys(ss, salt, kct, fpq)
        gcm = _aesgcm(enc_key)
        seal_hdr = {"alg": "AES-256-GCM", "kdf": SEAL_XWING, "mac": "HMAC-SHA256", "key": fpq,
                    "kem": "X-Wing", "kem_ct": kct.hex(), "salt": salt.hex(), "nonce8": nonce8.hex()}
    elif seal_to is not None:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        Y = bytes(seal_to)
        if len(Y) != 32:
            raise RBAError("a ChloHen public key is 32 bytes")
        salt = _fixed_seal["salt"] if _fixed_seal else os.urandom(16)
        nonce8 = _fixed_seal["nonce8"] if _fixed_seal else os.urandom(8)
        e = X25519PrivateKey.from_private_bytes(_fixed_seal["eph_priv"]) if _fixed_seal else X25519PrivateKey.generate()
        eph = _raw_pub(e.public_key())
        enc_key, mac_key = _x25519_keys(e.exchange(X25519PublicKey.from_public_bytes(Y)), salt, eph, Y)
        gcm = _aesgcm(enc_key)
        seal_hdr = {"alg": "AES-256-GCM", "kdf": SEAL_X25519, "mac": "HMAC-SHA256", "key": chlohen_key.fingerprint(Y),
                    "public": Y.hex(), "eph": eph.hex(), "salt": salt.hex(), "nonce8": nonce8.hex()}
    elif seal_pass is not None:
        salt = _fixed_seal["salt"] if _fixed_seal else os.urandom(16)
        nonce8 = _fixed_seal["nonce8"] if _fixed_seal else os.urandom(8)
        enc_key, mac_key = _keys(seal_pass, salt, **SCRYPT)
        gcm = _aesgcm(enc_key)
        seal_hdr = {"alg": "AES-256-GCM", "kdf": "scrypt", "mac": "HMAC-SHA256", "N": SCRYPT["n"],
                    "r": SCRYPT["r"], "p": SCRYPT["p"], "salt": salt.hex(), "nonce8": nonce8.hex()}

    entries, seen, offset, counter, dup = [], {}, 0, 0, 0

    def emit(body, piece, csha, is_text):
        nonlocal offset, counter, dup
        if csha in seen:                                          # dedup: same bytes -> same stored chunk
            dup += len(piece)
            return dict(seen[csha])
        m, blob = _encode_chunk(piece, is_text, d, strong) if d is not None else _encode_chunk_plain(piece, is_text, strong)
        rec = {"m": m, "off": offset, "usize": len(piece), "sha256": csha}
        if gcm is not None:
            if counter >= 2 ** 32:
                raise RBAError("too many chunks for one sealed archive")
            blob = gcm.encrypt(_nonce(nonce8, counter), blob, bytes.fromhex(csha))
            rec["n"] = counter; counter += 1
        rec["len"] = len(blob)
        body.write(blob); offset += len(blob)
        seen[csha] = rec
        return dict(rec)

    body_fd, body_path = tempfile.mkstemp(prefix=".rba2body-", dir=str(out.resolve().parent))
    try:
        with os.fdopen(body_fd, "wb") as body:                    # body streams to disk, never to RAM
            for p in _walk(src):
                rel = str(p.relative_to(src)).replace(os.sep, "/")
                safe_relpath(rel)
                whole, chunks, size = hashlib.sha256(), [], 0
                with p.open("rb") as fh:
                    is_text = _is_text(p, fh.read(8192)); fh.seek(0)
                    carry = b""
                    while True:
                        buf = carry + fh.read(chunk_size - len(carry))
                        if not buf:
                            break
                        eof = len(buf) < chunk_size
                        if is_text and cdc:
                            cut = _cdc_cut(buf, eof, chunk_size) or len(buf)
                        else:
                            cut = len(buf) if (eof or not is_text) else (_utf8_safe_cut(buf) or len(buf))
                        piece, carry = buf[:cut], buf[cut:]
                        whole.update(piece); size += len(piece)
                        chunks.append(emit(body, piece, hashlib.sha256(piece).hexdigest(), is_text))
                        if eof and not carry:
                            break
                if not chunks:                                    # empty file: one zero-length chunk
                    chunks.append(emit(body, b"", hashlib.sha256(b"").hexdigest(), False))
                entries.append({"path": rel, "size": size, "sha256": whole.hexdigest(), "chunks": chunks})

        spec = ("2.4" if seal_hdr and seal_hdr["kdf"] == SEAL_XWING else "2.3") if seal_to is not None else "2.2"
        if any(c["m"] in ("x", "sx") for e in entries for c in e["chunks"]):
            spec = "2.6"                                          # LZMA2 chunks: readers older than 2.6 cannot open
        header = {"format": "RBA2", "spec": spec, "chunk_size": chunk_size, "dict": dict_hdr,
                  "seal": seal_hdr, "created": int(time.time()) if created is None else int(created),
                  "entries": entries}
        hjson = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        prelude = MAGIC + bytes([VERSION, FLAG_SEALED if gcm else 0, 0, 0]) + struct.pack("<I", len(hjson))
        part = out.with_name(out.name + ".part")
        with open(part, "wb") as f, open(body_path, "rb") as body:
            f.write(prelude); f.write(hjson)
            if gcm is not None:                                   # authenticates prelude + whole index
                f.write(hmac.new(mac_key, prelude + hjson, hashlib.sha256).digest())
            f.write(struct.pack("<I", len(dz))); f.write(dz)
            shutil.copyfileobj(body, f, 1 << 20)
        os.replace(part, out)
    finally:
        try:
            os.unlink(body_path)
        except FileNotFoundError:
            pass

    return {"files": len(entries), "original_bytes": sum(e["size"] for e in entries),
            "archive_bytes": out.stat().st_size, "dict": (dict_hdr or {}).get("method", "none"),
            "sealed": gcm is not None, "stored_chunks": len(seen), "dedup_saved_bytes": dup}


# ---- open / read ------------------------------------------------------------------------------
class Archive:
    """Opens an RBA2 file. When sealed and given a passphrase, authenticates the index first.
    dict_path: the dictionary file for archives made with --external."""

    def __init__(self, path, seal_pass=None, dict_path=None, key=None):
        self.dict_path, self.key = dict_path, key
        self.f = open(path, "rb")
        try:
            self._open(seal_pass)
        except Exception:
            self.f.close(); raise

    def _open(self, seal_pass):
        pre = self.f.read(PRELUDE)
        if len(pre) < PRELUDE or pre[:4] != MAGIC:
            raise RBAError("not an RBA2 archive")
        if pre[4] != VERSION:
            raise RBAError("unsupported RBA version %d" % pre[4])
        self.flags = pre[5]
        if self.flags & ~FLAG_SEALED or pre[6:8] != b"\0\0":
            raise RBAError("unknown flag or reserved bits set")
        hlen = struct.unpack("<I", pre[8:12])[0]
        hjson = self.f.read(hlen)
        if len(hjson) != hlen:
            raise RBAError("truncated header")
        self.header = h = json.loads(hjson)
        self.sealed = bool(self.flags & FLAG_SEALED)
        if h.get("format") != "RBA2" or self.sealed != (h.get("seal") is not None):
            raise RBAError("header does not match the prelude")
        self.gcm = None
        if self.sealed:
            tag = self.f.read(32)
            s = h["seal"]
            if s.get("kdf") not in ("scrypt", SEAL_X25519, SEAL_XWING):
                raise RBAError("unknown seal type %r" % s.get("kdf"))
            if s.get("kdf") == SEAL_XWING and self.key is not None:
                seed = bytes(self.key)
                if len(seed) != 32 or chlohen_key.pq_fingerprint(chlohen_key.xwing_public(seed)) != s.get("key"):
                    raise RBAError("this archive is sealed to a different key (%s)" % s.get("key"))
                kct = bytes.fromhex(s["kem_ct"])
                enc_key, mac_key = _xwing_keys(chlohen_key.xwing_decaps(seed, kct), bytes.fromhex(s["salt"]), kct, s["key"])
                if not hmac.compare_digest(tag, hmac.new(mac_key, pre + hjson, hashlib.sha256).digest()):
                    raise RBAError("the archive index has been altered")
                self.gcm, self.nonce8 = _aesgcm(enc_key), bytes.fromhex(s["nonce8"])
            elif s.get("kdf") == SEAL_X25519 and self.key is not None:
                from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
                Y, eph = bytes.fromhex(s["public"]), bytes.fromhex(s["eph"])
                priv = X25519PrivateKey.from_private_bytes(self.key)
                if _raw_pub(priv.public_key()) != Y:
                    raise RBAError("this archive is sealed to a different key (%s)" % s.get("key"))
                enc_key, mac_key = _x25519_keys(priv.exchange(X25519PublicKey.from_public_bytes(eph)), bytes.fromhex(s["salt"]), eph, Y)
                if not hmac.compare_digest(tag, hmac.new(mac_key, pre + hjson, hashlib.sha256).digest()):
                    raise RBAError("the archive index has been altered")
                self.gcm, self.nonce8 = _aesgcm(enc_key), bytes.fromhex(s["nonce8"])
            elif s.get("kdf") == "scrypt" and seal_pass is not None:
                enc_key, mac_key = _keys(seal_pass, bytes.fromhex(s["salt"]), s["N"], s["r"], s["p"])
                if not hmac.compare_digest(tag, hmac.new(mac_key, pre + hjson, hashlib.sha256).digest()):
                    raise RBAError("wrong passphrase, or the archive index has been altered")
                self.gcm, self.nonce8 = _aesgcm(enc_key), bytes.fromhex(s["nonce8"])
        dlen = struct.unpack("<I", self.f.read(4))[0]
        self.dict_off = self.f.tell()
        self.body_off = self.dict_off + dlen
        self.d = None
        for e in h["entries"]:
            safe_relpath(e["path"])                               # reject a bad index before any write

    def dictionary(self):
        if self.d is None:
            dh = self.header.get("dict")
            if not dh:
                raise RBAError("chunk needs a dictionary but the archive has none")
            if dh.get("method") == "external":
                if not self.dict_path:
                    raise RBAError("this archive needs dictionary %s… (pass it with --dict)" % dh["sha256"][:12])
                raw = Path(self.dict_path).read_bytes()
                if hashlib.sha256(raw).hexdigest() != dh["sha256"]:
                    raise RBAError("wrong dictionary: this archive needs %s…" % dh["sha256"][:12])
            elif dh.get("method") == "deflate-raw":
                self.f.seek(self.dict_off)
                raw = _inflate(self.f.read(self.body_off - self.dict_off))
                if hashlib.sha256(raw).hexdigest() != dh["sha256"]:
                    raise RBAError("embedded dictionary failed its checksum")
            else:
                raise RBAError("unknown dictionary method %r" % dh.get("method"))
            self.d = rbsd3.build(json.loads(raw))
        return self.d

    def read_chunk(self, c):
        if self.sealed and self.gcm is None:
            s = self.header["seal"]
            raise RBAError(("archive is sealed to ChloHen key %s; its key sections are required" % s.get("key"))
                           if s.get("kdf") in (SEAL_X25519, SEAL_XWING) else "archive is sealed; a passphrase is required")
        self.f.seek(self.body_off + c["off"])
        stored = self.f.read(c["len"])
        if len(stored) != c["len"]:
            raise RBAError("truncated archive")
        if self.sealed:
            try:
                stored = self.gcm.decrypt(_nonce(self.nonce8, c["n"]), stored, bytes.fromhex(c["sha256"]))
            except Exception:
                raise RBAError("chunk failed authentication")
        try:
            data = _decode_chunk(c["m"], stored, self.dictionary() if c["m"] in ("sd", "sx") else None)
        except (zlib.error, lzma.LZMAError, ValueError, UnicodeDecodeError) as e:
            raise RBAError("chunk failed to decode: %s" % e)
        if len(data) != c["usize"] or hashlib.sha256(data).hexdigest() != c["sha256"]:
            raise RBAError("chunk checksum mismatch")
        return data

    def iter_file(self, e):
        whole, n = hashlib.sha256(), 0
        for c in e["chunks"]:
            data = self.read_chunk(c)
            whole.update(data); n += len(data)
            yield data
        if n != e["size"] or whole.hexdigest() != e["sha256"]:
            raise RBAError("file checksum mismatch: " + e["path"])

    def find(self, path):
        e = next((x for x in self.header["entries"] if x["path"] == path), None)
        if e is None:
            raise RBAError("no such file in archive: " + path)
        return e

    def close(self):
        self.f.close()


def unpack(archive, dest, seal_pass=None, dict_path=None, key=None):
    a = Archive(archive, seal_pass, dict_path, key)
    dest = Path(dest); dest.mkdir(parents=True, exist_ok=True); dest = dest.resolve(); n = 0
    try:
        for e in a.header["entries"]:
            op = dest.joinpath(*safe_relpath(e["path"]).parts)
            if dest not in op.resolve().parents:                  # also defeats pre-existing symlinks in dest
                raise RBAError("path escapes destination: " + e["path"])
            op.parent.mkdir(parents=True, exist_ok=True)
            part = op.with_name(op.name + ".part")
            try:
                with open(part, "wb") as o:
                    for data in a.iter_file(e):
                        o.write(data)
                os.replace(part, op)                              # only verified files ever appear
            except BaseException:
                part.unlink(missing_ok=True); raise
            n += 1
    finally:
        a.close()
    return {"files": n, "dict": (a.header.get("dict") or {}).get("method", "none"), "sealed": a.sealed}


def extract_one(archive, path, seal_pass=None, dict_path=None, key=None):
    """Random access: reads only that file's chunks (and the dictionary only if it needs 'sd')."""
    a = Archive(archive, seal_pass, dict_path, key)
    try:
        return b"".join(a.iter_file(a.find(path)))
    finally:
        a.close()


def verify(archive, seal_pass=None, dict_path=None, key=None):
    a = Archive(archive, seal_pass, dict_path, key); bad = []
    try:
        for e in a.header["entries"]:
            try:
                for _ in a.iter_file(e):
                    pass
            except RBAError:
                bad.append(e["path"])
    finally:
        a.close()
    return {"files": len(a.header["entries"]), "ok": len(a.header["entries"]) - len(bad), "bad": bad,
            "dict": (a.header.get("dict") or {}).get("method", "none"), "sealed": a.sealed}


def listing(archive):
    a = Archive(archive); a.close(); h = a.header; s = h.get("seal") or {}
    return {"format": h["format"], "spec": h.get("spec"), "sealed": a.sealed,
            "seal": ("chlohen-pq-key " + s.get("key", "")) if s.get("kdf") == SEAL_XWING else
                    ("chlohen-key " + s.get("key", "")) if s.get("kdf") == SEAL_X25519 else ("passphrase" if a.sealed else None),
            "dict": (h.get("dict") or {}).get("method", "none"), "chunk_size": h["chunk_size"],
            "index_authenticated": False if a.sealed else None,
            "files": [{"path": e["path"], "size": e["size"], "chunks": len(e["chunks"]),
                       "sha256": e["sha256"]} for e in h["entries"]]}


def _read_key(paths):
    """Rebuild a ChloHen key from section files, asking for the answers of locked sections."""
    docs = [chlohen_key.load(p) for p in paths]
    pubs = [d for d in docs if d.get("format") == chlohen_key.PQ_PUBLIC_FMT]
    secs = [d for d in docs if d.get("format") != chlohen_key.PQ_PUBLIC_FMT]
    answers = {}
    for sec in secs:
        if sec.get("locked"):
            hint = (" (hint: %s)" % sec["hint"]) if sec.get("hint") else ""
            answers[sec["x"]] = getpass.getpass("Answer for section %d%s: " % (sec["x"], hint))
    if secs and secs[0].get("format") == chlohen_key.PQ_SECTION_FMT:
        if len(pubs) != 1:
            raise RBAError("a ChloHen-PQ key also needs its key.public.json among the --key files")
        seed, _ = chlohen_key.rebuild_pq(pubs[0], secs, answers)
        return seed
    k, _ = chlohen_key.rebuild(secs, answers)
    return k


# ---- measure: how many bytes RoseByte saves on your own files (2.6) --------------------------------
def measure(src, strong=True):
    """Packs src (a file or folder) the normal way and with --strong, and compares with gzip -9 and xz -9 of the
    same bytes. Nothing leaves your machine."""
    import gzip
    src = Path(src)
    files = [src] if src.is_file() else list(_walk(src))
    raw = b"".join(f.read_bytes() for f in files)
    folder = src if src.is_dir() else None
    with tempfile.TemporaryDirectory() as td:
        if folder is None:
            folder = Path(td) / "in"; folder.mkdir(); shutil.copy2(src, folder / src.name)
        out = {"files": len(files), "original_bytes": len(raw), "gzip_9": len(gzip.compress(raw, 9)),
               "xz_9": len(lzma.compress(raw, preset=9)) if raw else 0}
        out["rba2"] = pack(folder, Path(td) / "a.rba2", created=0)["archive_bytes"]
        if strong:
            out["rba2_strong"] = pack(folder, Path(td) / "b.rba2", created=0, strong=True)["archive_bytes"]
    best = min(v for k, v in out.items() if k.startswith("rba2"))
    pct = lambda a: "%.1f%%" % (100 * (1 - a / out["original_bytes"])) if out["original_bytes"] else "0%"
    out["line"] = ("Packed with RoseByte: %s -> %s bytes (%s smaller; gzip -9: %s, xz -9: %s). "
                   "Every file checked by SHA-256." % (format(out["original_bytes"], ","), format(best, ","), pct(best),
                                                        pct(out["gzip_9"]), pct(out["xz_9"])))
    return out


# ---- update check: opt-in, only when you run it (2.6) ----------------------------------------------
def update_check(url=UPDATE_URL, timeout=5):
    """Asks jacknrose.co.uk for the latest version number. It sends nothing about you or your files: one plain
    request for a public file, which the site counts like any download. Never runs on its own."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "rba2/" + TOOL_VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        latest = json.loads(r.read(4096))
    ver = lambda v: tuple(int(x) for x in str(v).split(".")[:3])
    newer = ver(latest["version"]) > ver(TOOL_VERSION)
    return {"installed": TOOL_VERSION, "latest": latest["version"], "update": newer,
            "how": latest.get("how", "pip install -U rosebyte-rba2") if newer else "up to date",
            "notes": latest.get("notes", "")}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-V", "--version", action="version", version="rba2 " + TOOL_VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pk = sub.add_parser("pack"); pk.add_argument("src"); pk.add_argument("out")
    pk.add_argument("--dict", default=None, help="dictionary file (optional)")
    pk.add_argument("--external", action="store_true", help="name the dictionary instead of embedding it")
    pk.add_argument("--chunk", type=int, default=DEFAULT_CHUNK); pk.add_argument("--seal", action="store_true")
    pk.add_argument("--seal-to", default=None, metavar="KEY.public.json", help="seal to a ChloHen public key")
    pk.add_argument("--strong", action="store_true", help="also try LZMA2 per chunk: smaller, slower; needs an RBA2 2.6 reader")
    pk.add_argument("--fixed-chunks", action="store_true", help="cut text every --chunk bytes as before 2.6 (no content-defined cuts)")
    ms = sub.add_parser("measure", help="how many bytes RoseByte saves on a file or folder, against gzip and xz"); ms.add_argument("src")
    ms.add_argument("--quick", action="store_true", help="skip the --strong pack")
    sub.add_parser("update-check", help="ask jacknrose.co.uk if a newer version exists (only when you run it)")
    up = sub.add_parser("unpack"); up.add_argument("archive"); up.add_argument("dest")
    vf = sub.add_parser("verify"); vf.add_argument("archive")
    gt = sub.add_parser("get"); gt.add_argument("archive"); gt.add_argument("path"); gt.add_argument("outfile")
    for x in (up, vf, gt):
        x.add_argument("--seal", action="store_true"); x.add_argument("--dict", default=None)
        x.add_argument("--key", nargs="+", default=None, metavar="SECTION", help="ChloHen key section files")
    sub.add_parser("list").add_argument("archive")
    ky = sub.add_parser("key"); ks = ky.add_subparsers(dest="keycmd", required=True)
    kn = ks.add_parser("new"); kn.add_argument("--sections", type=int, default=3); kn.add_argument("--need", type=int, default=2)
    kn.add_argument("--pq", action="store_true", help="quantum-safe ChloHen-PQ key (ML-KEM-768 + X25519)")
    kn.add_argument("--holder", action="append", default=[], metavar="X=NAME", help="name the holder of section X (traceability)")
    kn.add_argument("--out", required=True); kn.add_argument("--lock", type=int, nargs="*", default=[], metavar="X",
                                                             help="lock these sections with an answer (asked at a hidden prompt)")
    kn.add_argument("--sign", action="store_true", help="a quantum-safe SIGNING key (ML-DSA-65) instead of a sealing key")
    kc = ks.add_parser("check"); kc.add_argument("sections", nargs="+")
    sg = sub.add_parser("sign", help="sign a file (writes FILE.sig)"); sg.add_argument("file")
    sg.add_argument("--key", nargs="+", required=True, metavar="FILE", help="the signing key's public file and enough sections")
    sg.add_argument("--label", default=None); sg.add_argument("--purpose", default="sign"); sg.add_argument("--out", default=None)
    sg.add_argument("--cosign", default=None, metavar="FIRST.sig", help="approve the same statement as an existing signature (K-of-N approval)")
    cs = sub.add_parser("checksig", help="check one signature, or K-of-N approval with --policy"); cs.add_argument("file")
    cs.add_argument("sig", nargs="+"); cs.add_argument("--signer", default=None, metavar="KEY.public.json")
    cs.add_argument("--policy", default=None, metavar="POLICY.json")
    po = sub.add_parser("policy", help="make a K-of-N approval policy from signing-key public files")
    po.add_argument("signers", nargs="+"); po.add_argument("--need", type=int, required=True)
    po.add_argument("--name", default="approval"); po.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        if a.cmd == "key":
            if a.keycmd == "new":
                answers, hints = {}, {}
                for x in a.lock:
                    ans = getpass.getpass("Answer to lock section %d: " % x)
                    if ans != getpass.getpass("Repeat answer: "):
                        raise RBAError("answers do not match")
                    answers[x] = ans; hints[x] = input("Hint for section %d (optional, stored in clear): " % x).strip() or None
                holders = {int(h.split("=", 1)[0]): h.split("=", 1)[1] for h in a.holder}
                if a.sign:
                    if a.lock:
                        raise RBAError("--lock is not available for signing keys yet")
                    pub, secs = chlohen_sign.new_sign_key(a.sections, a.need, holders)
                elif a.pq:
                    pub, secs = chlohen_key.new_pq_key(a.sections, a.need, holders, answers, hints)
                else:
                    pub, secs = chlohen_key.new_key(a.sections, a.need, answers, hints)
                pubpath, paths = chlohen_key.write_key(a.out, pub, secs)
                r = {"key": pub["key"], "need": a.need, "sections": a.sections, "public": pubpath, "section_files": paths,
                     "next": ("Keep the sections apart. Sign with: rba2 sign FILE --key " + pubpath + " SECTIONS..." if a.sign else
                              "Keep the sections apart (different people or places). Seal with --seal-to " + pubpath)}
            else:
                _read_key(a.sections); r = {"ok": True, "note": "these sections rebuild the key and fit its public key"}
            print(json.dumps(r, indent=1)); return
        if a.cmd == "measure":
            r = measure(a.src, strong=not a.quick); print(json.dumps(r, indent=1)); return
        if a.cmd == "update-check":
            try:
                r = update_check()
            except Exception as e:
                raise RBAError("could not reach jacknrose.co.uk: %s" % e)
            print(json.dumps(r, indent=1)); return
        if a.cmd == "sign":
            docs = [json.loads(Path(p).read_text()) for p in a.key]
            pubs = [d for d in docs if d.get("format") == chlohen_sign.PUB_FMT]
            if len(pubs) != 1:
                raise RBAError("give the signing key's public file (key.public.json) among the --key files")
            secs = [d for d in docs if d.get("format") == chlohen_sign.SEC_FMT]
            answers = {s["x"]: getpass.getpass("Answer for section %d: " % s["x"]) for s in secs if s.get("locked")}
            seed = chlohen_sign.rebuild_seed(pubs[0], secs, answers)
            data = Path(a.file).read_bytes()
            if a.cosign:                                          # sign exactly the statement the first approver signed
                st = json.loads(Path(a.cosign).read_text()).get("statement") or {}
                if st.get("sha256") != hashlib.sha256(data).hexdigest():
                    raise RBAError("--cosign: that signature is for a different file (its SHA-256 does not match)")
            else:
                st = chlohen_sign.statement(data, label=a.label if a.label is not None else Path(a.file).name, purpose=a.purpose)
            out = Path(a.out or (a.file + ".sig"))
            out.write_text(json.dumps(chlohen_sign.sign(seed, st), indent=1) + "\n")
            print(json.dumps({"signed": a.file, "sha256": st["sha256"], "signer": pubs[0]["key"], "signature": str(out)}, indent=1)); return
        if a.cmd == "checksig":
            data = Path(a.file).read_bytes()
            sigs = [json.loads(Path(p).read_text()) for p in a.sig]
            if a.policy:
                pol = json.loads(Path(a.policy).read_text())
                ok = chlohen_sign.verify_bundle(chlohen_sign.bundle(pol, sigs), pol, content=data)
                print(json.dumps({"valid": True, "approved_by": ok["signed_by"], "need": ok["need"], "statement": ok["statement"]}, indent=1)); return
            if len(sigs) != 1:
                raise RBAError("give one signature, or several with --policy")
            trusted = json.loads(Path(a.signer).read_text()) if a.signer else None
            st = chlohen_sign.verify(sigs[0], trusted=trusted, content=data)
            print(json.dumps({"valid": True, "signer": sigs[0]["signer"], "trusted_key_checked": bool(trusted), "statement": st,
                              **({} if trusted else {"warning": "no --signer given: this only proves the holder of key %s signed" % sigs[0]["signer"]})}, indent=1)); return
        if a.cmd == "policy":
            pol = chlohen_sign.new_policy(a.name, a.need, [json.loads(Path(p).read_text()) for p in a.signers])
            Path(a.out).write_text(json.dumps(pol, indent=1))
            print(json.dumps({"policy": a.out, "id": pol["id"], "need": pol["need"], "signers": len(pol["signers"])}, indent=1)); return
        sp = None
        if getattr(a, "seal", False):
            sp = getpass.getpass("Seal passphrase: ")
            if a.cmd == "pack" and sp != getpass.getpass("Repeat passphrase: "):
                raise RBAError("passphrases do not match")
        k = _read_key(a.key) if getattr(a, "key", None) else None
        if a.cmd == "pack":
            Y = None
            if a.seal_to:
                pub = chlohen_key.load(a.seal_to)
                if pub.get("format") == chlohen_key.PQ_PUBLIC_FMT:
                    Y = chlohen_key.check_pq_public(pub)
                elif pub.get("format") == chlohen_key.PUBLIC_FMT:
                    Y = bytes.fromhex(pub["public"])
                else:
                    raise RBAError("--seal-to needs a ChloHen key.public.json")
            r = pack(a.src, a.out, a.dict, a.chunk, sp, external=a.external, seal_to=Y, cdc=not a.fixed_chunks, strong=a.strong)
        elif a.cmd == "unpack":
            r = unpack(a.archive, a.dest, sp, a.dict, k)
        elif a.cmd == "verify":
            r = verify(a.archive, sp, a.dict, k)
        elif a.cmd == "get":
            data = extract_one(a.archive, a.path, sp, a.dict, k)
            Path(a.outfile).write_bytes(data); r = {"path": a.path, "bytes": len(data)}
        else:
            r = listing(a.archive)
        print(json.dumps(r, indent=1))
    except (RBAError, chlohen_key.KeyError_, chlohen_sign.SignError) as e:
        raise SystemExit("rba2: " + str(e))


if __name__ == "__main__":
    main()
