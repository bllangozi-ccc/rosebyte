# SPDX-License-Identifier: Apache-2.0
"""Our own Bonsai signer (key generation and signing, spec sections 4 and 5), written from docs/spec.md alone.
Deterministic: it must reproduce the published signatures byte for byte. For tests and Testnet only. AiA."""
import hashlib

import bonsai_ref as B

N = B.N
REGULAR, CUSTODY = 0, 1
LIVE = {REGULAR: (7, 7, 9), CUSTODY: (8, 8, 16)}        # built heights per layer, bottom first


def derived_sibling(prf, S, layer, tree, height):
    A = B.addr(layer, tree, 2, 0, height, 1)
    return hashlib.blake2b(S + A, digest_size=64, key=prf, person=b"ZPQPRNv1").digest()[:N]


class Key:
    def __init__(self, K, S, mode):
        assert len(K) == 40 and len(S) == 20 and mode in (REGULAR, CUSTODY)
        self.S, self.mode = S, mode
        self.seed, self.prf = B.derive(K, mode)
        self._trees = {}
        top = self._tree(2, 0)
        self.public = S + top[-1][0]

    # one-time keys
    def ots_secret(self, layer, tree, leaf, chain):
        return B.F(self.S, B.addr(layer, tree, 5, leaf, chain, 0), self.seed)

    def chain(self, layer, tree, leaf, i, val, start, stop):
        for s in range(start, stop):
            val = B.F(self.S, B.addr(layer, tree, 0, leaf, i, s), val)
        return val

    def ots_pk(self, layer, tree, leaf):
        ends = b"".join(self.chain(layer, tree, leaf, i, self.ots_secret(layer, tree, leaf, i), 0, 7)
                        for i in range(B.WOTS_CHAINS))
        return B.T(self.S, B.addr(layer, tree, 1, leaf), ends)

    def _tree(self, layer, tree):
        """All levels of the built part of an XMSS tree; level h is a list of nodes. Pruned levels above the built
        slice hold [left, derived right sibling] (regular keys)."""
        key = (layer, tree)
        if key in self._trees:
            return self._trees[key]
        full, live = B.LAYERS[layer], LIVE[self.mode][layer]
        levels = [[self.ots_pk(layer, tree, leaf) for leaf in range(1 << live)]]
        for h in range(1, live + 1):
            prev = levels[-1]
            levels.append([B.H(self.S, B.addr(layer, tree, 2, 0, h, j), prev[2 * j], prev[2 * j + 1])
                           for j in range(len(prev) // 2)])
        for h in range(live, full):                      # pruned: derive the right sibling at each height
            sib = derived_sibling(self.prf, self.S, layer, tree, h)
            levels[h] = [levels[h][0], sib]
            levels.append([B.H(self.S, B.addr(layer, tree, 2, 0, h + 1, 0), levels[h][0], sib)])
        self._trees[key] = levels
        return levels

    def auth_path(self, layer, tree, leaf):
        levels = self._tree(layer, tree)
        return b"".join(levels[h][(leaf >> h) ^ 1] for h in range(B.LAYERS[layer]))

    def fors(self, idx, J):
        tree, leaf = J >> 8, J & 0xFF
        out, roots = b"", b""
        for t in range(B.K_FORS):
            base = t << B.A_FORS
            secrets = [B.F(self.S, B.addr(0, tree, 6, leaf, 0, base + i), self.seed) for i in range(1 << B.A_FORS)]
            level = [B.F(self.S, B.addr(0, tree, 3, leaf, 0, base + i), secrets[i]) for i in range(1 << B.A_FORS)]
            x, path = idx[t], b""
            for h in range(1, B.A_FORS + 1):
                path += level[x ^ 1]
                off = base >> (h - 1)
                level = [B.H(self.S, B.addr(0, tree, 3, leaf, h, (off >> 1) + j), level[2 * j], level[2 * j + 1])
                         for j in range(len(level) // 2)]
                x >>= 1
            out += secrets[idx[t]] + path
            roots += level[0]
        return out, B.T(self.S, B.addr(0, tree, 4, leaf), roots)

    def sign(self, msg, ctx=b"", counter_from=(0, 0, 0)):
        """counter_from: start each layer's counter search here. Anything but zeros breaks the spec's
        smallest-counter rule on purpose; only for test vectors made with a public test key."""
        mp = B.m_prime(msg, ctx)
        for c in range(1 << 32):
            R = B.randomizer(self.prf, self.S, mp, c)
            idx, J = B.split_digest(B.digest(R, self.public, mp))
            if self.mode == CUSTODY or (J & 0xFE008080) == 0:
                break
        sig, V = self.fors(idx, J)
        sig = R + sig
        for layer, h in enumerate(B.LAYERS):
            tree, leaf = J >> h, J & ((1 << h) - 1)
            ctr = first_from(self.S, layer, tree, leaf, V, counter_from[layer])   # the smallest, unless testing
            d = B.digits_of(B.G(self.S, B.addr(layer, tree, 0, leaf), V, B.be32(ctr)))
            sig += B.be32(ctr) + b"".join(self.chain(layer, tree, leaf, i, self.ots_secret(layer, tree, leaf, i), 0, d[i])
                                          for i in range(B.WOTS_CHAINS))
            sig += self.auth_path(layer, tree, leaf)
            V, J = self._tree(layer, tree)[-1][0], tree
        assert len(sig) == B.SIG_BYTES
        return sig


def first_from(S, layer, tree, leaf, V, start):
    for c in range(start, 1 << 32):
        d = B.digits_of(B.G(S, B.addr(layer, tree, 0, leaf), V, B.be32(c)))
        if d is not None and sum(d) == B.DIGIT_SUM:
            return c
    raise RuntimeError("no qualifying counter")
