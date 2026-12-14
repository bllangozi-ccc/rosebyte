    ZIP: Unassigned
    Title: Policy Encoding, Policy Hash and Short Confirmation Code for Post-Quantum Threshold Wallets
    Owners: Jack n Rose (PointSixPool) <https://jacknrose.co.uk>
    Status: Draft (not submitted)
    Category: Wallet
    Created: 2026-12-14
    License: Apache-2.0
    Discussions-To: https://github.com/zcash/zips/pull/1542

# Terminology

The key words "MUST", "MUST NOT", "SHOULD" and "MAY" are to be interpreted as described in BCP 14 when, and only
when, they appear in all capitals. *Key batch*, *PQ wallet policy*, *cosigner* and *threshold body* are as in ZIP 48
Revision 1. *Seed fingerprint* is as in ZIP 32.

# Abstract

ZIP 48 Revision 1 specifies the fields of a key batch and of a PQ wallet policy, and says that cosigners SHOULD
confirm over a separate channel that they hold the same policy. It leaves open the byte encoding of a batch and of a
policy, and a hash by which cosigners compare policies. This proposal specifies:

1. a byte encoding of a key batch (CHB1) and of a PQ wallet policy (CHP1);
2. a policy hash, and a fingerprint of it for screens and QR codes;
3. a short confirmation code that people read to each other, made with committed nonces so that a dishonest
   cosigner cannot search for keys that give two different policies the same code.

# Motivation

The review of ZIP 48 Revision 1 found two ways for one dishonest cosigner to give out addresses it alone can spend:
assembling the policy with a lower threshold for one cosigner, and replacing another cosigner's keys in an update.
Each wallet can check only its own key at each index, so neither attack fails that check. Both fail when every
cosigner compares the complete policy. ZIP 48 left "a standardized policy hash and mandatory confirmation procedure
to a separate proposal" (review thread on zcash/zips#1542). This is that proposal.

A second case was reported on the same pull request: two wallets showed the same addresses while their policies
held different keys at indices that define no address yet. A hash over the defined addresses misses it. The policy
hash below covers every key of every list.

# Specification

All integers are little-endian. `CompactSize` is as in the Zcash protocol and MUST be minimally encoded.

## Key batch encoding (CHB1)

| Field | Size | Value |
|---|---|---|
| version | 1 | `0x01` |
| coin_type | 4 | SLIP 44 coin type of the network (133 Mainnet, 1 Testnet and Regtest) |
| seed_fingerprint | 32 | ZIP 32 seed fingerprint |
| account | 4 | below 2^31 |
| script_type | 4 | `PQScriptType` (133273) |
| mode | 1 | 0 regular, 1 high-volume |
| start | 4 | index of the first key |
| count | CompactSize | at least 1 |
| keys | 40 × count | Bonsai public keys, in index order |

A decoder MUST refuse a batch with another version, another coin type than its own network, a non-minimal count,
trailing bytes, a repeated key, or any field outside the ranges of ZIP 48.

## Policy encoding (CHP1)

| Field | Size | Value |
|---|---|---|
| version | 1 | `0x01` |
| coin_type | 4 | as above |
| k | 1 | threshold |
| n | 1 | number of cosigners, 2 to 20 |
| then, for each cosigner in policy order: | | |
| seed_fingerprint | 32 | |
| account | 4 | |
| script_type | 4 | |
| mode | 1 | |
| count | CompactSize | length of the cosigner's key list |
| keys | 40 × count | the whole list from index 0, including keys of indices at which the policy defines no address yet |

## Policy hash and fingerprint

    policy_hash = BLAKE2b-256(personalization = "ChloHen_PolicyV1", CHP1(policy))

The fingerprint is the first 160 bits of `policy_hash`, written in Crockford base32 as 8 groups of 4 characters
(for example `PYR9-2N7E-781W-HR3R-DGZF-Z0TJ-8B0S-5DZP`). It is deliberately not a list of words, so that a user
cannot mistake it for a seed phrase.

A wallet MUST show the fingerprint, k and n before it shows the first address of a policy, and after it accepts an
update. Cosigners SHOULD compare fingerprints, by machine (QR code) or by eye.

## Short confirmation code

For comparison by voice, a 9-digit code is derived with committed nonces:

1. With its batch, each cosigner `i` sends `C_i = BLAKE2b-256("ChloHen_SASCommt", r_i || seed_fingerprint_i ||
   account_i)` for a fresh random 32-byte nonce `r_i`, and MUST NOT reveal `r_i` yet.
2. After the policy is assembled and a cosigner has received every `C_j`, it reveals `r_i`.
3. Every wallet checks each `r_j` against `C_j`. On any mismatch it MUST abort the setup.
4. `code = BLAKE2b-256("ChloHen_SAS_Code", policy_hash || C_1 || … || C_n || r_1 || … || r_n)`. The first 8 bytes,
   read as a big-endian integer modulo 10^9, give 9 digits, written `ddd ddd ddd`.

Cosigners read their codes to each other over a channel that authenticates voices or faces. A wallet MUST NOT show
an address of the policy until its user confirms that every cosigner read the same code.

## Updates

An update is accepted only under the rules of ZIP 48 ("PQ wallet policy"). After an update, the wallet computes the
new policy hash and fingerprint, and cosigners compare them as above. A new short code needs new nonces.

# Rationale

- **Whole key lists.** Hashing only the addresses that exist would miss a cosigner whose pending keys differ, which
  a later batch would turn into addresses that cosigner controls.
- **Order of cosigners.** ZIP 48 uses the order of cosigners to name their key lists, so two policies with the same
  keys in another cosigner order are different policies, although their addresses are the same.
- **Why nonces.** Without them, a short code is a truncated hash, and a dishonest cosigner can try keys for its own
  pending entries until its policy and the honest one share a code: our tests find a 16-bit match in about 54,000
  tries. With committed nonces, the code depends on values that nobody knows when the policy is fixed, so a cheat
  matches only by chance, about 1 in 10^9 per run. This is the method of ZRTP's Short Authentication String.
- **Why not words.** A list of words looks like a seed phrase; a user asked to read one aloud may learn the habit
  of reading out word lists.

# Security considerations

- The fingerprint resists collisions at 2^80 work. The short code relies on the commitments, not on its length.
- A cosigner that refuses to reveal its nonce stops the setup; it gains nothing, because no address is shown.
- These checks prove that cosigners hold the same policy. They do not prove that each other cosigner derived its
  keys correctly; ZIP 48's own-key check covers each wallet's own keys only.

# Test vectors

`policy-vectors.json` in the reference implementation gives batches, policies, hashes, fingerprints, nonces,
commitments and codes, including a policy with a pending key.

# Reference implementation

`chlohen_policy.py` (standard library only), with `test_policy.py` (33 checks) and `test_own_keys.py`:
https://github.com/bllangozi-ccc/rosebyte/tree/chlohen-zcash-kit/examples/chlohen-zcash-kit

# References

- ZIP 32: Shielded Hierarchical Deterministic Wallets (seed fingerprints, registered key derivation)
- ZIP 48 Revision 1 draft, zcash/zips#1542
- BIP 129: Bitcoin Secure Multisig Setup; BIP 388: Wallet Policies for Descriptor Wallets
- RFC 6189: ZRTP (Short Authentication String with hash commitment)

This draft was written with AI assistance (AiA). It has not been reviewed by the ZIP Editors.
