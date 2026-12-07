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

  python3 rba2.py pack    SRC_DIR  out.rba2  [--chunk N] [--seal] [--dict FILE [--external]]
  python3 rba2.py unpack  out.rba2  DEST_DIR [--seal] [--dict FILE]
  python3 rba2.py verify  out.rba2            [--seal] [--dict FILE]
  python3 rba2.py get     out.rba2  PATH  OUTFILE [--seal] [--dict FILE]   (one file, random access)
  python3 rba2.py list    out.rba2
--seal prompts for the passphrase on the terminal (never on the command line, never logged).
"""
import sys, os, json, zlib, hashlib, hmac, struct, argparse, time, getpass, tempfile, shutil
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rbsd3

MAGIC, VERSION = b"RBA2", 2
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
def _decode_chunk(m, blob, d):
    if m == "sd":
        return rbsd3.expand(_inflate(blob).decode("utf-8"), d).encode("utf-8")
    if m == "d":
        return _inflate(blob)
    if m == "store":
        return blob
    raise RBAError("unknown chunk method %r" % (m,))


def _encode_chunk(src, is_text, d):
    m, blob = "store", src
    if is_text and src:
        try:
            short = rbsd3.shorten(src.decode("utf-8"), d).encode("utf-8")
        except UnicodeDecodeError:
            return m, blob
        for cm, cb in (("sd", _deflate(short)), ("d", _deflate(src))):
            if len(cb) < len(blob) and _decode_chunk(cm, cb, d) == src:
                m, blob = cm, cb
    return m, blob


def _encode_chunk_plain(src, is_text=False):
    """No dictionary: DEFLATE when it is smaller, else store."""
    if src:
        cb = _deflate(src)
        if len(cb) < len(src) and _inflate(cb) == src:
            return "d", cb
    return "store", src


# ---- sealing ----------------------------------------------------------------------------------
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


def pack(src, out, dictfile=None, chunk_size=DEFAULT_CHUNK, seal_pass=None, _fixed_seal=None, created=None, external=False):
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
    if seal_pass is not None:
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
        m, blob = _encode_chunk(piece, is_text, d) if d is not None else _encode_chunk_plain(piece, is_text)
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
                        cut = len(buf) if (eof or not is_text) else (_utf8_safe_cut(buf) or len(buf))
                        piece, carry = buf[:cut], buf[cut:]
                        whole.update(piece); size += len(piece)
                        chunks.append(emit(body, piece, hashlib.sha256(piece).hexdigest(), is_text))
                        if eof and not carry:
                            break
                if not chunks:                                    # empty file: one zero-length chunk
                    chunks.append(emit(body, b"", hashlib.sha256(b"").hexdigest(), False))
                entries.append({"path": rel, "size": size, "sha256": whole.hexdigest(), "chunks": chunks})

        header = {"format": "RBA2", "spec": "2.2", "chunk_size": chunk_size, "dict": dict_hdr,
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

    def __init__(self, path, seal_pass=None, dict_path=None):
        self.dict_path = dict_path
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
            if seal_pass is not None:
                s = h["seal"]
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
            raise RBAError("archive is sealed; a passphrase is required")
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
            data = _decode_chunk(c["m"], stored, self.dictionary() if c["m"] == "sd" else None)
        except (zlib.error, ValueError, UnicodeDecodeError) as e:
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


def unpack(archive, dest, seal_pass=None, dict_path=None):
    a = Archive(archive, seal_pass, dict_path)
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


def extract_one(archive, path, seal_pass=None, dict_path=None):
    """Random access: reads only that file's chunks (and the dictionary only if it needs 'sd')."""
    a = Archive(archive, seal_pass, dict_path)
    try:
        return b"".join(a.iter_file(a.find(path)))
    finally:
        a.close()


def verify(archive, seal_pass=None, dict_path=None):
    a = Archive(archive, seal_pass, dict_path); bad = []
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
    a = Archive(archive); a.close(); h = a.header
    return {"format": h["format"], "spec": h.get("spec"), "sealed": a.sealed,
            "dict": (h.get("dict") or {}).get("method", "none"), "chunk_size": h["chunk_size"],
            "index_authenticated": False if a.sealed else None,
            "files": [{"path": e["path"], "size": e["size"], "chunks": len(e["chunks"]),
                       "sha256": e["sha256"]} for e in h["entries"]]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pk = sub.add_parser("pack"); pk.add_argument("src"); pk.add_argument("out")
    pk.add_argument("--dict", default=None, help="dictionary file (optional)")
    pk.add_argument("--external", action="store_true", help="name the dictionary instead of embedding it")
    pk.add_argument("--chunk", type=int, default=DEFAULT_CHUNK); pk.add_argument("--seal", action="store_true")
    up = sub.add_parser("unpack"); up.add_argument("archive"); up.add_argument("dest")
    vf = sub.add_parser("verify"); vf.add_argument("archive")
    gt = sub.add_parser("get"); gt.add_argument("archive"); gt.add_argument("path"); gt.add_argument("outfile")
    for x in (up, vf, gt):
        x.add_argument("--seal", action="store_true"); x.add_argument("--dict", default=None)
    sub.add_parser("list").add_argument("archive")
    a = ap.parse_args()
    try:
        sp = None
        if getattr(a, "seal", False):
            sp = getpass.getpass("Seal passphrase: ")
            if a.cmd == "pack" and sp != getpass.getpass("Repeat passphrase: "):
                raise RBAError("passphrases do not match")
        if a.cmd == "pack":
            r = pack(a.src, a.out, a.dict, a.chunk, sp, external=a.external)
        elif a.cmd == "unpack":
            r = unpack(a.archive, a.dest, sp, a.dict)
        elif a.cmd == "verify":
            r = verify(a.archive, sp, a.dict)
        elif a.cmd == "get":
            data = extract_one(a.archive, a.path, sp, a.dict)
            Path(a.outfile).write_bytes(data); r = {"path": a.path, "bytes": len(data)}
        else:
            r = listing(a.archive)
        print(json.dumps(r, indent=1))
    except RBAError as e:
        raise SystemExit("rba2: " + str(e))


if __name__ == "__main__":
    main()
