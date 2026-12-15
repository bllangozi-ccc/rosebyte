#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""Minimal RBA2 reader written ONLY from RBA2-format-spec.md (rev 2.3).

It deliberately imports neither rba2.py nor rbsd3.py. If it agrees with the reference on every
test vector, the spec is complete enough to build a reader from - which is the point of this
file. It is also the shortest model for a C# port: one pass per section of the spec.

  python3 rba2_reader_min.py ARCHIVE [PASSPHRASE] [--dict FILE]   -> prints {path: sha256} for every file
"""
import sys, json, struct, zlib, hashlib, hmac


def expand(s, snip, codes):                                       # spec §7.2
    out, i, n = [], 0, len(s)
    alnum = lambda c: c.isascii() and c.isalnum()
    while i < n:
        if s[i] != "~":
            j = s.find("~", i); j = n if j < 0 else j
            out.append(s[i:j]); i = j
        elif i + 1 < n and s[i + 1] == "~":
            out.append("~"); i += 2
        elif i + 2 < n and s[i + 1].isascii() and s[i + 1].isdigit() and alnum(s[i + 2]):
            out.append(snip[s[i + 1:i + 3]]); i += 3              # KeyError = unknown code = fail
        elif i + 1 < n and s[i + 1] == "_":
            c = s[i + 1:i + 4]
            if len(c) != 3 or not (alnum(c[1]) and alnum(c[2])):
                raise ValueError("bad ~_ code")
            out.append(snip[c]); i += 4
        else:
            j = i + 1
            while j < n and alnum(s[j]):
                j += 1
            out.append(codes[s[i + 1:j]]); i = j
    return "".join(out)


def read(path, passphrase=None, dict_path=None, key=None):
    f = open(path, "rb")
    pre = f.read(12)                                              # spec §3
    assert pre[:4] == b"RBA2" and pre[4] == 2 and pre[5] in (0, 1) and pre[6:8] == b"\0\0"
    hjson = f.read(struct.unpack("<I", pre[8:12])[0])
    h = json.loads(hjson)                                         # spec §4
    gcm = None
    if pre[5] & 1:                                                # spec §8
        tag = f.read(32)
        s = h["seal"]
        if s["kdf"] == "x25519-hkdf-sha256":                     # spec §8b: sealed to a ChloHen key
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            from cryptography.hazmat.primitives import hashes
            eph, Y = bytes.fromhex(s["eph"]), bytes.fromhex(s["public"])
            shared = X25519PrivateKey.from_private_bytes(key).exchange(X25519PublicKey.from_public_bytes(eph))
            km = HKDF(algorithm=hashes.SHA256(), length=64, salt=bytes.fromhex(s["salt"]),
                      info=b"RBA2 seal x25519 v1|" + eph + Y).derive(shared)
        else:
            km = hashlib.scrypt(passphrase.encode(), salt=bytes.fromhex(s["salt"]), n=s["N"], r=s["r"],
                                p=s["p"], dklen=64, maxmem=1 << 26)
        if not hmac.compare_digest(tag, hmac.new(km[32:], pre + hjson, hashlib.sha256).digest()):
            raise SystemExit("index authentication failed")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        gcm, nonce8 = AESGCM(km[:32]), bytes.fromhex(s["nonce8"])
    blob = f.read(struct.unpack("<I", f.read(4))[0])                            # spec §5
    dh, snip, codes = h.get("dict"), {}, {}
    if dh:
        if dh["method"] == "external":
            if not dict_path:
                raise SystemExit("needs dictionary " + dh["sha256"][:12])
            raw = open(dict_path, "rb").read()
        else:
            assert dh["method"] == "deflate-raw" and blob
            raw = zlib.decompress(blob, -15)
        assert hashlib.sha256(raw).hexdigest() == dh["sha256"], "wrong dictionary"
        dj = json.loads(raw)
        pair = lambda e, a, b: (e[0], e[1]) if isinstance(e, list) else (e[a], e[b])
        snip = {c: t for t, c in (pair(e, "s", "c") for e in dj["snippets"])}  # spec §7.1
        codes = {c: t for t, c in (pair(e, "w", "c") for e in dj["words"])}
        codes.update({c: t for t, c in (pair(e, "p", "c") for e in dj.get("phrases", []))})
    else:
        assert not blob
    body = f.tell()
    result = {}
    for e in h["entries"]:
        p = e["path"]
        assert p and not p.startswith("/") and "\\" not in p and ".." not in p.split("/")
        whole = hashlib.sha256()
        for c in e["chunks"]:                                     # spec §6, §9
            f.seek(body + c["off"]); b = f.read(c["len"])
            if gcm:
                b = gcm.decrypt(nonce8 + struct.pack(">I", c["n"]), b, bytes.fromhex(c["sha256"]))
            if c["m"] == "d":
                b = zlib.decompress(b, -15)
            elif c["m"] == "sd":
                b = expand(zlib.decompress(b, -15).decode(), snip, codes).encode()
            elif c["m"] in ("x", "sx"):                         # spec 2.6: raw LZMA2, preset 9
                import lzma
                b = lzma.decompress(b, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}])
                if c["m"] == "sx":
                    b = expand(b.decode(), snip, codes).encode()
            assert hashlib.sha256(b).hexdigest() == c["sha256"]
            whole.update(b)
        assert whole.hexdigest() == e["sha256"]
        result[p] = whole.hexdigest()
    return result


if __name__ == "__main__":
    args = sys.argv[1:]; dp = None
    if "--dict" in args:
        i = args.index("--dict"); dp = args[i + 1]; del args[i:i + 2]
    print(json.dumps(read(args[0], args[1] if len(args) > 1 else None, dp), indent=1))
