# ChloHen Zcash PQ kit 0.1.1

**ChloHen** is Jack n Rose's set of quantum-safe key tools. For Zcash NU8 it has:

- **RBonsai**: our own implementation of Bonsai (ZIP 274), written from the ZIP text.
- **RoZec**: K-of-N custody using ZIP 48 Revision 1 threshold bodies.
- **TNWG**: a Testnet wallet generator, with an offline browser edition.

This kit lets you check our claims in about a minute, offline, with plain `python3` and no dependencies:

    python3 check.py                                      # 28 checks
    python3 check.py --kat path/to/bonsai/vectors/kat.json   # + every case of the Bonsai reference vectors (65 checks)
    python3 check.py --tv path/to/zcash-test-vectors          # + the ZIP 273 Bonsai spends of zcash-test-vectors#165

What it checks:

1. **ZIP 48 Revision 1 threshold bodies.** Sorted keys, 42n + 2 or 42n + 3 bytes, the `01 k` push above 16, and
   refusal of one key, a repeated key, or 21 keys.
2. **Public Testnet 2-of-3 spends.** `data/testnet-threshold-spends.json` holds the raw funding and spending
   transactions as served by a Zebra 8.0.0-rc.1 Testnet node, with the ZIP 248 digest of each spend computed with
   `zcash_primitives` 0.32.0-pre.1 (`V7SighashData`, `V7SignatureContext::Pq { index: 0 }`). For each spend the kit
   checks that the input script and the commitment really are in the raw transactions, that the body commits to the
   spent output, the key order, the 15,761-byte layout (`4d 841e SIG, 00, 4d 841e SIG, 4c 80 BODY` for the ZIP 48
   wallet), and that the script passes our ZIP 273 evaluator with that digest. A one-signature attempt from the ZIP 48
   wallet, which the node refused ("script verification failed"), fails here too.
   - ZIP 48 (sorted) wallet: funded `fe401d02…47ae` (block 4,744,423), spent with keys 1 + 3 `c224075a…990c` (block 4,744,437).
   - Earlier wallet with unsorted keys: funded `6fc10214…c82a`, spent `c2db231f…cea2` (block 4,743,677). Consensus
     accepted the unsorted body, as ZIP 273 allows; ZIP 48 signers would not sign it.
3. **ZIP 273 signing vectors from zcash/zips#1573.** RBonsai regenerates both signatures and both input scripts, and the
   high-volume key's public key and commitment, byte for byte.

**Draft ZIP 48 threshold vectors** (for zcash/zcash-test-vectors#167). `zip_0048_pq.py` writes, from fixed (K, S)
keys, the same output on every run:

    python3 zip_0048_pq.py --out out            # about a minute; --no-custody skips the high-volume keys

16 spends that pass (1-of-2, 2-of-2, all 2-of-3 pairs, keys supplied out of order, 3-of-5, 16-of-16, 17-of-20 with
`01 11`, 2-of-3 with high-volume keys), one that consensus accepts but a ZIP 48 signer refuses (unsorted body), six that
fail (k - 1, k + 1, swapped slots, another digest, short signatures, a body that does not match the commitment), and
five key sets the builder must refuse. Each case gives the keys as supplied and as used in the body, the body, its
commitment, the digest, the signer slots, the signatures, the input script, `valid` and `signer_accepts`. Output uses the
layouts of zcash/zcash-test-vectors#165: `json/` (wire byte order), `zcash/` (commitment and digest byte-reversed) and
`rust/`, plus `zip_0048_pq.full.json` with the signatures and the refused key sets. These are our
reading of ZIP 273 and ZIP 48, not reviewed by the ZIP authors. A 17-of-20 spend of the same shape (16 approvals
refused, 17 accepted) was mined by Zebra on regtest.

Changes in 0.1.1: our evaluator reads a `01 k` threshold push as a script number (0.1.0 compared it as bytes, so
valid spends with k above 16 failed), and `rbonsai/rozec_script.py` gained the ZIP 317 / ZIP 273 fee helpers.

With `--tv`, every row of `zip_0273_bonsai.json` in both `json/` (wire byte order) and `zcash/` (commitment and
digest reversed) gets the expected `signature_valid` and `valid`, the same `signing_message`, and the single-key body
of its key. The vectors are read as data only.

You can recompute the ZIP 248 digests from the raw hex with your own library and compare them, so the kit does not ask
you to trust our transaction code.

`rbonsai/` holds the three files the checks use: the verifier and parameters (`bonsai_ref.py`), the signer
(`bonsai_sign.py`), and the ZIP 273 / ZIP 48 script code and evaluator (`rozec_script.py`). The full tools are at
https://jacknrose.co.uk/rozec and https://jacknrose.co.uk/tnwg.

Testnet only. Not independently audited. Apache-2.0 (see LICENSE). Jack n Rose (PointSixPool), AiA (AI-assisted).
