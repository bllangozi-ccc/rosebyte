# ChloHen-PQ Sign v1: quantum-safe signatures, split signing keys and K-of-N approval

Status: draft for review, December 2026. Reference code: `chlohen_sign.py` (Python) and
`browser/chlohensign.js` (browser and Node 20+). Tests: `test_chlohen_sign.py` (42 checks) and
`browser/test_sign_browser.mjs` (33 checks, both directions against Python). Licence: Apache-2.0.

ChloHen-PQ Sign adds signing to ChloHen-PQ (`CHLOHEN-PQ.md`). It does three things:

1. **Signs** content with ML-DSA-65 (NIST FIPS 204), a quantum-safe signature.
2. **Backs up** the signing key K-of-N, using the same split as ChloHen-PQ, with a public commitment for each section.
3. **Approves** with K of N people: a policy lists who may sign and how many must. A bundle passes when enough
   *different* listed people signed the *same* statement.

There is no new mathematics. It uses only FIPS 204 ML-DSA-65, SHA-256 and the GF(2⁸) Shamir split of ChloHen-PQ.

**What it is not.** It does not sign blockchain transactions, and it is not a threshold signature scheme.
Each approver signs on their own, and the bundle is a list of ordinary signatures. A chain such as Zcash
must use its own consensus signature scheme. For Zcash that may become Bonsai, a hash-based scheme
published in December 2026 and not yet active on mainnet. ChloHen-PQ Sign sits beside such a scheme, for
off-chain work:

- signing releases, archives and backups;
- recording that a board or a team approved a transfer before anyone sends it;
- keeping a recoverable, split backup of a signing seed.

The `suite` field travels with every key and signature, so other schemes can be added later without
changing the formats. Those schemes are SLH-DSA (FIPS 205) and Bonsai once its specification is final.

## 1. Suites

| suite | scheme | public key | signature | status |
|---|---|---|---|---|
| `ml-dsa-65` | ML-DSA-65, FIPS 204, pure mode, empty context, hedged signing | 1952 bytes | 3309 bytes | v1 |
| `slh-dsa-shake-128s`, `slh-dsa-shake-192s` | SLH-DSA, FIPS 205 | 32 / 48 | 7856 / 16224 | reserved |
| `bonsai` | Zcash Bonsai (SPHINCS-based) | — | about 7.8 KB | reserved; waits for its final spec and vectors |

Implementations must refuse any suite they do not support. They must not fall back to another suite.

A signing key is a 32-byte seed ξ. The ML-DSA-65 key pair is `ML-DSA.KeyGen_internal(ξ)` (FIPS 204, Algorithm 6).
Implementations must pass the 25 NIST ACVP ML-DSA-65 keyGen vectors and the 15 sigVer vectors (pure mode, with and
without context). These are in `test-vectors/chlohen-pq/nist-acvp-ml-dsa-65.json`, taken from usnistgov/ACVP-Server.

## 2. Fingerprint and key files

- `fingerprint = hex(SHA-256("chlohen-pq-signkey-1|" || suite || "|" || pk))[0:32]`. The suite is part of
  the hash, so the same bytes can never mean two different keys.
- Public file `chlohen-pq-signkey-public-1`: `{format, suite, key (fingerprint), public (hex), need, total,
  commitments {"x": hex}, created}`.
- Sections use the ChloHen-PQ section format `chlohen-pq-section-1`: `{format, key, x, need, total, holder?, locked, y}`.
  They are the same files as sealing-key sections. A section from a sealing key cannot rebuild a signing
  key, because the fingerprints differ.
- The split and the commitments are exactly as in CHLOHEN-PQ.md §3:
  - GF(2⁸), polynomial 0x11b;
  - `commitment = hex(SHA-256("chlohen-pq-share-1|" || fp || "|" || x || "|" || y))`.
  - One difference: `need` may be 1, which means each section alone is a whole backup. That suits one
    person who keeps several copies.
- Rebuilding checks each section against its commitment first, so a forged section is named. Once rebuilt,
  the seed must reproduce the published public key.

## 3. Statements and signatures

A signature signs a **statement**, not the raw file:

```
statement = {"v": 1, "sha256": hex SHA-256 of the content, "label": text up to 300 characters,
             "purpose": text 1 to 40 characters, "time": whole seconds since 1970 (UTC)}
message   = "CHLOHEN-PQ-SIG-v1\n" || canonical_json({"statement": statement, "suite": suite, "signer": fingerprint})
signature = ML-DSA.Sign(sk, message, ctx = empty)      (FIPS 204 Algorithm 2, hedged)
```

**Canonical JSON** is UTF-8 JSON with keys sorted by code point and no spaces. Every character from U+007F upwards (DEL included) is written as `\uXXXX` in lower-case hex, with surrogate pairs for characters
beyond the BMP. Numbers are whole numbers only. This is what Python's
`json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)` produces. The browser code matches
it byte for byte, and the tests include labels with £, é, ✓, 🚀, U+2028, quotes and backslashes.

The domain string and the suite and signer inside the message mean a signature cannot be replayed as
another suite, as another signer, or as a signature from a different protocol.

Signature file `chlohen-pq-signature-1`: `{format, suite, signer, public, statement, sig}`. A detached
signature for a file `F` is written to `F.sig`.

**Verification**, in this order. Each step refuses on failure.

1. Format and suite are known, and the lengths are exact (1952 / 3309 bytes).
2. `fingerprint(public) == signer`.
3. If the caller gave a trusted key (a public file, a fingerprint or a list), `signer` must be in it.
   Without a trusted key, a valid signature proves only that "whoever holds key `signer` signed this".
   Tools must say so.
4. The statement is well formed.
5. ML-DSA verification of `message` passes.
6. If the content is given, its SHA-256 must equal `statement.sha256`.

## 4. K-of-N approval

```
policy = {"format": "chlohen-pq-policy-1", "name": up to 120 chars, "need": K,
          "signers": [{"key", "suite", "public", "holder"?}, …]  (sorted by key, no duplicates, 1 ≤ K ≤ N ≤ 64),
          "id": hex(SHA-256(canonical_json(policy without "id")))[0:32]}
bundle = {"format": "chlohen-pq-bundle-1", "policy": policy id, "statement": …, "signatures": [signature files]}
```

A bundle is valid when all of these hold:

- the policy's id matches its contents, so an edited threshold or signer list is refused;
- the bundle names that policy id;
- every signature signs the identical statement;
- at least K **different** policy keys each produce a valid signature.

A signer that is not in the policy is ignored, never counted. The same signer appearing twice counts once.
A signature that claims a policy key but carries another public key is refused.

Each approver keeps their own split signing key, so a K-of-N approval can sit on top of a K-of-N backup.
One approver who loses a device rebuilds their key from their own sections. That changes nothing for the others.

## 5. Command line (rba2.py)

```
rba2 key new --sign --sections 3 --need 2 --holder 1=Laptop --holder 2=Safe --out mykey
rba2 sign release.tar.gz --key mykey/key.public.json mykey/section-1.json mykey/section-2.json   # writes release.tar.gz.sig
rba2 checksig release.tar.gz release.tar.gz.sig --signer mykey/key.public.json
rba2 policy alice/key.public.json bob/key.public.json carol/key.public.json --need 2 --name "Release" --out policy.json
rba2 checksig release.tar.gz alice.sig carol.sig --policy policy.json
```

## 6. Limits and cautions

- A signature proves who signed and what. It does not prove *when*: `time` is the signer's own claim. If
  that matters, use a timestamping service or a public log (for example Shield).
- Revoking a signing key is outside this format. Publish a compromised key fingerprint on Shield, a public
  signed log, and check it before trusting old signatures.
- Locked sections (answer-protected) are supported by the Python reference. The browser code asks for
  them to be unlocked first.
- ML-DSA signing is hedged (randomised), so the fixed vector `chlohen-pq-sign-v1.json` is verify-only.
  The noble ML-DSA-65 code used in the browser reproduces all 30 NIST ACVP sigGen ML-DSA-65 signatures
  (pure mode, both deterministic and hedged with the given randomness) byte for byte.
- This is a draft that has not been independently audited. Please report problems through the contact
  page (kind "Security report") or open a GitHub issue.
