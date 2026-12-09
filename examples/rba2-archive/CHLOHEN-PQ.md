# ChloHen-PQ v1: quantum-safe split keys and sealing

Status: draft for review, December 2026. Reference code: `chlohen_key.py` (Python) and
`browser/chlohenpq.js` (browser and Node 20+). Tests: `test_chlohen_pq.py` (37 checks),
`browser/test_pq_browser.mjs` (20 checks, both directions against Python).
Licence: Apache-2.0.

ChloHen-PQ protects a 32-byte secret seed. The seed is the decapsulation key of an X-Wing hybrid KEM
(ML-KEM-768 + X25519), so anything sealed to the public key needs **both** ML-KEM-768 and X25519 broken
to open. The seed is split K-of-N with Shamir sharing over GF(2⁸). Every share has a public commitment,
so a forged share is named, and a leaked share can be matched to its holder.

It uses only published primitives: FIPS 203 ML-KEM-768, X25519 (RFC 7748), SHA3-256 and SHAKE256
(FIPS 202), SHA-256, HKDF-SHA256 (RFC 5869), AES-256-GCM, HMAC-SHA256 and scrypt (RFC 7914). There is
no new mathematics.

ChloHen-PQ is custody and recovery: it does **not** sign blockchain transactions. See the white paper
for how it fits next to post-quantum signatures (ML-DSA, SLH-DSA).

## 1. X-Wing

X-Wing is exactly as specified in draft-connolly-cfrg-xwing-kem-11:

- `expanded = SHAKE256(seed, 96 bytes)`; ML-KEM-768 `KeyGen_internal(d = expanded[0:32], z = expanded[32:64])`;
  X25519 private scalar `expanded[64:96]`.
- Public key (1216 bytes) = `pk_M (1184) || pk_X (32)`. Ciphertext (1120 bytes) = `ct_M (1088) || ct_X (32)`.
- Shared secret = `SHA3-256(ss_M || ss_X || ct_X || pk_X || 5c2e2f2f5e5c)`.

Implementations must pass the three official vectors in `test-vectors/chlohen-pq/xwing-draft-11.json`
(public key from seed, shared secret from ciphertext). Decapsulation refuses a ciphertext whose X25519
part gives the all-zero output.

## 2. Key and fingerprint

- `fingerprint = hex(SHA-256("chlohen-pq-key-1|" || pk))[0:32]` (128 bits, 32 hex characters).

## 3. Splitting

- Field GF(2⁸) with reduction polynomial 0x11b. Each seed byte `k_b` gets its own random polynomial
  `f_b(x) = k_b ⊕ a_1·x ⊕ … ⊕ a_{K−1}·x^{K−1}`, coefficients from a CSPRNG.
- Section x (1 ≤ x ≤ N ≤ 255) holds `y = f_0(x) || … || f_31(x)` (32 bytes). `2 ≤ K ≤ N`.
- Any K distinct sections rebuild the seed by Lagrange interpolation at x = 0. K−1 sections fit
  every possible seed equally well.
- Once the public key is published, the seed is protected by X-Wing's computational security
  (about 128-bit post-quantum), not information-theoretically.

## 4. Commitments and tracing

- `commitment(x) = hex(SHA-256("chlohen-pq-share-1|" || fp || "|" || byte(x) || "|" || y))`.
- The public file lists the commitment of every section. Before interpolation, each presented share is
  checked against its commitment; a mismatch is refused **and names the section**.
- A share found in the wild is matched to its x the same way. The holder of each x is recorded in the
  section (`holder`) and in the owner's own register, so the leak points to a person or place.

## 5. Files (JSON)

`key.public.json` — share freely:
```
{"format":"chlohen-pq-public-1","alg":"X-Wing (...)","key":FP,"public":HEX(pk),
 "need":K,"total":N,"commitments":{"1":HEX,...},"created":UNIX}
```
`section-<x>.json` — secret, file mode 0600:
```
{"format":"chlohen-pq-section-1","key":FP,"x":x,"need":K,"total":N,"holder":"name"?,
 "locked":false,"y":HEX}
```
A locked section replaces `y` with `salt` (16), `nonce` (12) and `ct`:
AES-256-GCM under `scrypt(answer, salt, N=2^15, r=8, p=1, 32)`, associated data
`"chlohen-pq-section-1|FP|x|K|N|holder"`. Changing the holder label breaks the lock.

## 6. Sealing any small secret (layer 2)

```
(ct, ss) = X-Wing.Encaps(pk);  to = fingerprint(pk)
key      = HKDF-SHA256(ikm = ss, salt = SHA-256(ct), info = "ChloHen-PQ seal v1|" || to, 32 bytes)
body     = AES-256-GCM(key, nonce 12 random bytes, plaintext, aad = "chlohen-pq-sealed-1|" || to || "|" || label)
{"format":"chlohen-pq-sealed-1","alg":"X-Wing + HKDF-SHA256 + AES-256-GCM","to":to,
 "kem_ct":HEX(ct),"nonce":HEX,"label":label?,"body":HEX}
```
To keep each section sealed at rest, it is sealed to its **holder's own** X-Wing key (a separate 32-byte
seed held by that person). The plaintext is the section's JSON.

## 7. RBA2 archives (format spec 2.4)

`--seal-to` a ChloHen-PQ public file writes `"spec":"2.4"` and the seal header
```
{"alg":"AES-256-GCM","kdf":"xwing-hkdf-sha256","mac":"HMAC-SHA256","key":FP,"kem":"X-Wing",
 "kem_ct":HEX(1120 bytes),"salt":HEX(16),"nonce8":HEX(8)}
```
`km = HKDF-SHA256(ss, salt, "RBA2 seal xwing v1|" || SHA-256(kem_ct) || FP, 64)`; `km[0:32]` is the
AES-256-GCM chunk key and `km[32:64]` the HMAC-SHA256 key over prelude and index, exactly as for spec 2.3.
Readers that know only 2.3 refuse the unknown `kdf`.

## 8. Requirements for implementations

1. Coefficients, seeds and nonces from the platform CSPRNG only.
2. Check commitments before interpolating, and check the rebuilt public key after.
3. Compare secrets and commitments in constant time; zero seeds after use where the language allows.
4. Never write a seed or a rebuilt key to disk or logs.
5. Pass every vector in `test-vectors/chlohen-pq/` and open the other implementation's output.

## 9. Not yet done

Independent review and audit; a hardware-wallet or HSM implementation; on-chain K-of-N signing
(white paper, layer 3). The browser code uses `@noble/post-quantum` 0.8.0, which its author has
self-audited but which has no independent audit yet.
