# SPDX-License-Identifier: Apache-2.0
"""An independent Bonsai (ZPQ-B2SB-160, revision 0.4.0-rc.2/rc.3) implementation, written by Jack n Rose from
docs/spec.md alone (sections 1 to 7), without reading the reference Rust or Python code. Standard library only.
For testing other implementations against; not for protecting anything of value. AiA (AI-assisted)."""
import hashlib
import struct

N, K_FORS, A_FORS, LAYERS = 20, 18, 10, (8, 8, 16)
PK_BYTES, SIG_BYTES, WOTS_CHAINS, DIGIT_SUM = 40, 7812, 53, 232
P_HASH = "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a"


def be32(x):
    return struct.pack(">I", x)


def addr(layer, tree, typ, a=0, b=0, c=0):
    return bytes([layer]) + struct.pack(">Q", tree) + bytes([typ]) + struct.pack(">III", a, b, c)


def F(S, A, X):
    return hashlib.blake2s(S + bytes(44) + A + X, digest_size=32).digest()[:N]


def H(S, A, L, R):
    return hashlib.blake2s(S + bytes(44) + A + L + R, digest_size=32).digest()[:N]


def T(S, A, nodes):
    return hashlib.blake2b(S + bytes(108) + A + nodes, digest_size=64).digest()[:N]


def G(S, A, V, c4):
    return hashlib.blake2s(S + A + V + c4, digest_size=32, person=b"ZPQWOTv1").digest()[:N]


def m_prime(msg, ctx):
    if len(ctx) > 255:
        raise ValueError("context over 255 bytes")
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def digest(R, pk, mp):
    I = hashlib.blake2b(R + pk + mp, digest_size=64, person=b"ZPQMSGv1").digest()
    return hashlib.blake2b(R + pk[:N] + I, digest_size=64, person=b"ZPQDGSv1").digest()


def split_digest(D):
    bits = int.from_bytes(D, "big")
    total = len(D) * 8
    def take(start, width):
        return (bits >> (total - start - width)) & ((1 << width) - 1)
    idx = [take(10 * t, 10) for t in range(K_FORS)]
    return idx, take(180, 32)


def digits_of(g):
    v = int.from_bytes(g, "big")
    if v >> 159:
        return None                                  # leading bit must be zero
    return [(v >> (159 - 3 * (i + 1))) & 7 for i in range(WOTS_CHAINS)]


def fors_pk(S, sig, idx, J):
    tree, leaf = J >> 8, J & 0xFF
    roots = b""
    for t in range(K_FORS):
        proof = sig[20 + 220 * t: 20 + 220 * (t + 1)]
        x = (t << A_FORS) + idx[t]
        node = F(S, addr(0, tree, 3, leaf, 0, x), proof[:N])
        for h in range(1, A_FORS + 1):
            sib = proof[N * h: N * (h + 1)]
            node = H(S, addr(0, tree, 3, leaf, h, x >> 1), *((node, sib) if x % 2 == 0 else (sib, node)))
            x >>= 1
        roots += node
    return T(S, addr(0, tree, 4, leaf), roots)


def verify(pk, msg, ctx, sig, trace=None):
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES or len(ctx) > 255:
        return False
    S, root = pk[:N], pk[N:]
    R = sig[:N]
    idx, J = split_digest(digest(R, pk, m_prime(msg, ctx)))
    V = fors_pk(S, sig, idx, J)
    if trace is not None:
        trace.update(fors_leaves=idx, hypertree_index=J, fors_public_key=V.hex(), counters=[], layer_roots=[])
    off = 3980
    for layer, h in enumerate(LAYERS):
        tree, leaf = J >> h, J & ((1 << h) - 1)
        ots = sig[off: off + 4 + WOTS_CHAINS * N]
        path = sig[off + len(ots): off + len(ots) + h * N]
        off += len(ots) + len(path)
        c4 = ots[:4]
        d = digits_of(G(S, addr(layer, tree, 0, leaf), V, c4))
        if d is None or sum(d) != DIGIT_SUM:
            return False
        ends = b""
        for i, di in enumerate(d):
            val = ots[4 + N * i: 4 + N * (i + 1)]
            for s in range(di, 7):
                val = F(S, addr(layer, tree, 0, leaf, i, s), val)
            ends += val
        node, x = T(S, addr(layer, tree, 1, leaf), ends), leaf
        for hh in range(1, h + 1):
            sib = path[N * (hh - 1): N * hh]
            node = H(S, addr(layer, tree, 2, 0, hh, x >> 1), *((node, sib) if x % 2 == 0 else (sib, node)))
            x >>= 1
        if trace is not None:
            trace["counters"].append(int.from_bytes(c4, "big")); trace["layer_roots"].append(node.hex())
        V, J = node, tree
    return V == root


# ---- signer-side derivations (section 4 and 5), to check what a signer must reproduce
def param_block():
    i = be32
    p = b"".join(i(v) for v in (20, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4))
    for name in (b"ZPQMSGv1", b"ZPQDGSv1", b"ZPQRNDv1"):
        p += i(16) + name + bytes(8)
    p += i(8) + b"ZPQWOTv1"
    p += i(16) + b"ZPQPRNv1" + bytes(8)
    p += i(11) + b"BLAKE2s-256"
    return p


def derive(K, mode):
    hp = hashlib.blake2b(param_block(), digest_size=64).digest()
    m = bytes([mode])
    seed = hashlib.blake2b(m + b"\x00" + hp, digest_size=64, key=K).digest()[:N]
    prf = hashlib.blake2b(m + b"\x01" + hp, digest_size=64, key=K).digest()[:N]
    return seed, prf


def randomizer(prf, S, mp, c):
    return hashlib.blake2b(S + mp + be32(c), digest_size=64, key=prf, person=b"ZPQRNDv1").digest()[:N]


def first_counter(S, layer, tree, leaf, V, limit=1 << 20):
    for c in range(limit):
        d = digits_of(G(S, addr(layer, tree, 0, leaf), V, be32(c)))
        if d is not None and sum(d) == DIGIT_SUM:
            return c
    return None
