# SPDX-License-Identifier: Apache-2.0
"""RoZec: K-of-N Bonsai spending bodies for Zcash NU8 PQ outputs (ZIP 273), our own code. AiA (AI-assisted).
body(keys, k)   <K1> OP_CHECKPQSIG <K2> OP_CHECKPQSIGADD ... <Kn> OP_CHECKPQSIGADD OP_k OP_NUMEQUAL
commitment      BLAKE2b-256 of the body, personalization "ZcashIP273Script"
input_script    one argument per key in REVERSE key order (a signature or an empty item), then the body last,
                each pushed in its shortest form
evaluate        our evaluator for exactly these bodies (an independent check of the K-of-N logic, not consensus code)"""
import hashlib

import bonsai_ref as B

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_NUMEQUAL = 0x00, 0x4C, 0x4D, 0x9C
OP_CHECKPQSIG, OP_CHECKPQSIGVERIFY, OP_CHECKPQSIGADD = 0xBA, 0xBB, 0xBC
CONTEXT = b"ZcashT"
MAX_CHECKS, MAX_BODY, MAX_ARG = 20, 10_000, 7_812


def small_int(n):
    if not 1 <= n <= 16:
        raise ValueError("threshold must be 1..16 for OP_1..OP_16")
    return bytes([0x50 + n])


def push(item):
    n = len(item)
    if n == 0:
        return bytes([OP_0])
    if n == 1 and 1 <= item[0] <= 16:
        return bytes([0x50 + item[0]])          # OP_1..OP_16
    if n == 1 and item[0] == 0x81:
        return bytes([0x4F])                    # OP_1NEGATE
    if n <= 75:
        return bytes([n]) + item
    if n <= 255:
        return bytes([OP_PUSHDATA1, n]) + item
    if n <= 65535:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + item
    raise ValueError("item too long")


def body(keys, k):
    if not 1 <= k <= len(keys) <= MAX_CHECKS:
        raise ValueError("need 1 <= k <= n <= %d" % MAX_CHECKS)
    if len(set(keys)) != len(keys) or any(len(x) != B.PK_BYTES for x in keys):
        raise ValueError("keys must be distinct 40-byte Bonsai public keys")
    out = b""
    for i, pk in enumerate(keys):
        out += push(pk) + bytes([OP_CHECKPQSIG if i == 0 else OP_CHECKPQSIGADD])
    out += small_int(k) + bytes([OP_NUMEQUAL])
    assert len(out) <= MAX_BODY
    return out


def zip48_push_k(k):
    """ZIP 48 Revision 1: OP_1..OP_16 for k <= 16, else the two bytes 0x01 || k (k up to 20)."""
    if 1 <= k <= 16:
        return bytes([0x50 + k])
    if 17 <= k <= 20:
        return bytes([0x01, k])
    raise ValueError("threshold must be 1..20")


def zip48_body(keys, k):
    """The threshold body of ZIP 48 Revision 1: 2 to 20 distinct keys, sorted in ascending order of their 40-byte
    encodings (unsigned byte strings), then <k> OP_NUMEQUAL. Returns (sorted_keys, body)."""
    if not 2 <= len(keys) <= 20 or not 1 <= k <= len(keys):
        raise ValueError("ZIP 48 threshold body: need 2 <= n <= 20 and 1 <= k <= n")
    if len(set(keys)) != len(keys) or any(len(x) != B.PK_BYTES for x in keys):
        raise ValueError("keys must be distinct 40-byte Bonsai public keys")
    ks = sorted(keys)
    out = b""
    for i, pk in enumerate(ks):
        out += push(pk) + bytes([OP_CHECKPQSIG if i == 0 else OP_CHECKPQSIGADD])
    out += zip48_push_k(k) + bytes([OP_NUMEQUAL])
    assert len(out) == 42 * len(ks) + (2 if k <= 16 else 3)
    return ks, out


def is_zip48_sorted(keys):
    return list(keys) == sorted(keys)


def compact_size_len(n):
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5 if n <= 0xFFFFFFFF else 9


def threshold_input_script_len(n, k, body_len):
    """ZIP 48: L = 7815k + (n - k) + p + |body|, p = 2 (OP_PUSHDATA1) or 3 (OP_PUSHDATA2)."""
    return 7_815 * k + (n - k) + (2 if body_len <= 255 else 3) + body_len


def pq_input_fee_bytes(script_len):
    """ZIP 273 Fees: a PQ input contributes 36 + 4 + 2 + CompactSizeLen(L) + L bytes to P."""
    return 36 + 4 + 2 + compact_size_len(script_len) + script_len


def zip317_logical_actions(pq_input_script_lens, transparent_out_bytes, legacy_in_bytes=0, shielded_actions=0):
    """ZIP 317 with ZIP 273's v7 input term: ceiling((5T + P) / 800); outputs ceiling(out_bytes / 34); grace 2."""
    P = sum(pq_input_fee_bytes(L) for L in pq_input_script_lens)
    inp = -(-(5 * legacy_in_bytes + P) // 800)
    out = -(-transparent_out_bytes // 34)
    return max(2, max(inp, out) + shielded_actions)


MARGINAL_FEE = 5_000
PQ_DUST = 57            # ZIP 273: a PQ output is dust below 57 zatoshis
P2PKH_OUT_BYTES = 34    # 8 value + 1 length + 25 script
PQ_OUT_BYTES = 42       # ZIP 273


def commitment(body_bytes):
    return hashlib.blake2b(body_bytes, digest_size=32, person=b"ZcashIP273Script").digest()


def input_script(sigs_by_key, keys, body_bytes):
    """sigs_by_key: {key_index: signature}; missing signers get empty items."""
    args = [sigs_by_key.get(i, b"") for i in range(len(keys))]
    return b"".join(push(a) for a in reversed(args)) + push(body_bytes)


def parse_pushes(script):
    items, i = [], 0
    while i < len(script):
        op = script[i]; i += 1
        if op == OP_0:
            items.append(b"")
        elif 1 <= op <= 75:
            items.append(script[i:i + op]); i += op
        elif op == OP_PUSHDATA1:
            n = script[i]; items.append(script[i + 1:i + 1 + n]); i += 1 + n
        elif op == OP_PUSHDATA2:
            n = int.from_bytes(script[i:i + 2], "little"); items.append(script[i + 2:i + 2 + n]); i += 2 + n
        elif 0x51 <= op <= 0x60:
            items.append(bytes([op - 0x50]))
        else:
            raise ValueError("not a push-only input script")
    return items


def script_num(x):
    """An integer, or a minimally encoded script number of at most 4 bytes (e.g. ZIP 48's 01 11 for k = 17)."""
    if isinstance(x, int):
        return x
    if len(x) > 4 or (x and x[-1] & 0x7F == 0 and (len(x) == 1 or not x[-2] & 0x80)):
        raise ValueError("not a minimal script number")
    if not x:
        return 0
    v = int.from_bytes(x, "little")
    return -(v & ~(0x80 << 8 * (len(x) - 1))) if x[-1] & 0x80 else v


def evaluate(input_script_bytes, commit, digest32):
    """True if the input script spends an output with this commitment, for this 32-byte signature digest."""
    items = parse_pushes(input_script_bytes)
    if not items or len(items) > 1000:
        return False
    bod, args = items[-1], items[:-1]
    if commitment(bod) != commit or any(len(a) > MAX_ARG for a in args):
        return False
    stack, i, checks = list(args), 0, 0
    while i < len(bod):
        op = bod[i]; i += 1
        if 1 <= op <= 75:
            stack.append(bod[i:i + op]); i += op
        elif 0x51 <= op <= 0x60:
            stack.append(op - 0x50)
        elif op in (OP_CHECKPQSIG, OP_CHECKPQSIGADD):
            pk = stack.pop()
            n = stack.pop() if op == OP_CHECKPQSIGADD else None
            sig = stack.pop()
            ok = False
            if sig:
                checks += 1
                if checks > MAX_CHECKS or len(sig) != B.SIG_BYTES or len(pk) != B.PK_BYTES:
                    return False                  # a non-empty signature must be exact; budget exceeded fails
                ok = B.verify(pk, digest32, CONTEXT, sig)
                if not ok:
                    return False                  # a non-empty signature that fails makes the script fail (NULLFAIL-style)
            stack.append(int(ok) if op == OP_CHECKPQSIG else n + int(ok))
        elif op == OP_NUMEQUAL:
            b, a = stack.pop(), stack.pop()
            try:
                stack.append(int(script_num(a) == script_num(b)))
            except ValueError:
                return False
        else:
            return False
    return len(stack) == 1 and stack[0] == 1
