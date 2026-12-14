#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ZIP 32 registered key derivation and the ZIP 48 Revision 1 key path, written from the ZIP texts.

  m_pq / 48' / coin_type' / account' / 133273' / 0' / (index', [scheme, mode])

ZIP 32: MKGh, CKDh (hardened only, with lead byte and tag), RegKD, CKDreg, derive_child_cryptovalue, seed
fingerprints. ZIP 48: the 64-byte cryptovalue C gives the Bonsai secret K = C[0:40] and public seed S = C[40:60].
ZIP 48's ContextString is provisional ("Zcash PQ transparent keys"), so no Mainnet key is derived here.
Testnet only. Not audited. AiA (AI-assisted). Jack n Rose.
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rbonsai"))
import bonsai_sign as BS  # noqa: E402

REG_MKG_DOMAIN, REG_CKD_DOMAIN = b"ZIPRegistered_KD", 0xAC
CONTEXT_STRING = b"Zcash PQ transparent keys"            # ZIP 48 / ZIP 333, provisional
PQ_SCRIPT_TYPE, HARDENED = 133273, 2 ** 31
COIN_TYPE = {"testnet": 1, "regtest": 1}                  # no Mainnet while the context string is provisional


def blake2b_512(person, data):
    return hashlib.blake2b(data, digest_size=64, person=person).digest()


def prf_expand(sk, t):
    return blake2b_512(b"Zcash_ExpandSeed", sk + t)


def mkgh(domain, ikm):
    i = blake2b_512(domain, ikm)
    return i[:32], i[32:]


def ckdh(domain_byte, parent, i, lead, tag):
    sk, c = parent
    if i < HARDENED:
        raise ValueError("only hardened derivation")
    lead_enc = b"" if lead == 0 and tag == b"" else bytes([lead])
    out = prf_expand(c, bytes([domain_byte]) + sk + struct.pack("<I", i) + lead_enc + tag)
    return out[:32], out[32:]


def check_seed(seed):
    if not 32 <= len(seed) <= 252:
        raise ValueError("a ZIP 32 seed is 32 to 252 bytes")


def reg_kd(context, seed, zip_number):
    check_seed(seed)
    if not 1 <= len(context) <= 252:
        raise ValueError("the context string is 1 to 252 bytes")
    m = mkgh(REG_MKG_DOMAIN, bytes([len(context)]) + context + bytes([len(seed)]) + seed)
    return ckdh(REG_CKD_DOMAIN, m, zip_number + HARDENED, 0, b"")


def ckd_reg(parent, i, tag=b""):
    return ckdh(REG_CKD_DOMAIN, parent, i, 0, tag)


def derive_child_cryptovalue(parent, i, tag=b""):
    a, b = ckdh(REG_CKD_DOMAIN, parent, i, 1, tag)
    return a + b


def seed_fingerprint(seed):
    check_seed(seed)
    return hashlib.blake2b(bytes([len(seed)]) + seed, digest_size=32, person=b"Zcash_HD_Seed_FP").digest()


def zip48_cryptovalue(seed, network, account, index, mode):
    if network not in COIN_TYPE:
        raise ValueError("no Mainnet keys while ZIP 48's context string is provisional")
    if not (0 <= account < HARDENED and 0 <= index < HARDENED) or mode not in (0, 1):
        raise ValueError("account and index below 2^31; mode 0 or 1")
    node = reg_kd(CONTEXT_STRING, seed, 48)
    for i in (COIN_TYPE[network], account, PQ_SCRIPT_TYPE, 0):         # coin_type', account', script_type', change'
        node = ckd_reg(node, i + HARDENED)
    return derive_child_cryptovalue(node, index + HARDENED, bytes([1, mode]))    # (index', [scheme 1, mode])


def zip48_key(seed, network, account, index, mode=0):
    """The Bonsai key of this cosigner at this index (K and S are kept inside the Key object)."""
    c = zip48_cryptovalue(seed, network, account, index, mode)
    return BS.Key(c[:40], c[40:60], BS.CUSTODY if mode else BS.REGULAR)


def zip48_public_keys(seed, network, account, start, count, mode=0):
    return [zip48_key(seed, network, account, i, mode).public for i in range(start, start + count)]
