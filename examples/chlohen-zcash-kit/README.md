# ChloHen Zcash PQ kit 0.1.0

**ChloHen** is Jack n Rose's set of quantum-safe key tools. For Zcash NU8 it has:

- **RBonsai**: our own implementation of Bonsai (ZIP 274), written from the ZIP text.
- **RoZec**: K-of-N custody using ZIP 48 Revision 1 threshold bodies.
- **TNWG**: a Testnet wallet generator, with an offline browser edition.

This kit lets you check our claims in about a minute, offline, with plain `python3` and no dependencies:

    python3 check.py                                      # 28 checks
    python3 check.py --kat path/to/bonsai/vectors/kat.json   # + every case of the Bonsai reference vectors (65 checks)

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

You can recompute the ZIP 248 digests from the raw hex with your own library and compare them, so the kit does not ask
you to trust our transaction code.

`rbonsai/` holds the three files the checks use: the verifier and parameters (`bonsai_ref.py`), the signer
(`bonsai_sign.py`), and the ZIP 273 / ZIP 48 script code and evaluator (`rozec_script.py`). The full tools are at
https://jacknrose.co.uk/rozec and https://jacknrose.co.uk/tnwg.

Testnet only. Not independently audited. Apache-2.0 (see LICENSE). Jack n Rose (PointSixPool), AiA (AI-assisted).
