# ChloHen-PQ Sign: statement v2 (DRAFT for review)

Status: **draft, open for review**. Nothing here is implemented yet. The plan agreed on the Zcash forum
([thread](https://forum.zcashcommunity.com/t/chlohen-pq-quantum-safe-key-backup-and-k-of-n-approval-alongside-bonsai/60057))
is: agree this text first (fields, domain string, error codes), then publish the verifier and the positive
and negative vectors, which reviewers check against their own code. This part is keyless: nothing here takes a seed.

Thanks to anggadzatma, Anirudh-712 and zeckzodel for the review that led to it.

## 1. Why v2

A v1 signature (CHLOHEN-PQ-SIGN.md §3) covers the content hash, label, purpose, time, suite and signer.
It does **not** cover the approval policy, the network, an expiry or a nonce. So:

1. signatures collected under one policy can be put into a bundle for another policy listing the same keys;
2. an approval never expires and can be presented again later (replay);
3. nothing ties an approval to one chain;
4. `verify_bundle` can pass without the verifier stating what it is approving.

v2 binds all of these, and makes verifiers state what they expect.

## 2. The statement

```
statement = {
  "v":         2,
  "sha256":    64 hex, SHA-256 of what is approved (for a spend: the transaction or proposal bytes),
  "label":     text, up to 300 characters,
  "purpose":   text, 1 to 40 characters,
  "time":      whole seconds since 1970 (UTC), the signer's clock,
  "nonce":     32 hex (16 random bytes), fresh for every statement,
  "policy":    32 hex, the policy id this approval is for, or "" for a lone signature,
  "network":   network id (§3), or "none",
  "not_after": whole seconds; 0 means "never" and is refused in approval bundles,
  "anchor":    null, or {"height": int, "hash": 64 hex, "window": 1..100000}
}
message = "CHLOHEN-PQ-SIG-v2\n" || canonical_json({"statement": statement, "suite": suite, "signer": fingerprint})
```

- **Exact fields.** All ten fields are present, and no others. A verifier refuses unknown or missing fields,
  so a v2 statement cannot be read as v1, or the reverse.
- **Separate domain.** `CHLOHEN-PQ-SIG-v2\n` replaces `CHLOHEN-PQ-SIG-v1\n`, so a v2 signature can never
  verify as v1, or the reverse.
- **Encoding.** Canonical JSON is exactly as in v1 (§3 there): sorted keys, no spaces, non-ASCII escaped,
  whole numbers only.
- **Anchor.** The block hash is in display order (byte-reversed SHA-256d of the header), as explorers and
  `getblockhash` show it.

## 3. Network ids

A network id names the chain by its genesis block, so a label cannot be confused or spoofed:

```
zcash:<first 32 hex characters of the genesis block hash>
Zcash Mainnet  zcash:00040fe8ec8471911baa1db1266ea15d
Zcash Testnet  zcash:05a60a92d99d85997cce3b87616c089f
```

Other chains would use their own prefix in the same way. `none` means the statement is not for any chain,
for example a signed backup file.

## 4. What the verifier supplies

| Input | Required | Meaning |
|---|---|---|
| expected content, or its SHA-256 | always, for bundles | what the verifier is about to approve |
| network | yes (default `none`) | the network the verifier acts on |
| now | no (default: local clock) | the verifier's time; tests pass it explicitly |
| chain view | if the statement has an anchor | `tip_height()` and `hash_at(height)` from the verifier's own node |
| ledger | recommended for bundles | nonces already accepted for this policy |

**The chain view is a small interface.** In live use it is the verifier's own node: Zebra's or zcashd's
`getblockcount` and `getblockhash`. In tests it is a recorded fixture of real blocks
(`test-vectors/chlohen-pq/chain/`). No implementation may accept a placeholder hash: a test must prove the
check itself, not a shortcut around it.

## 5. Checks, in this exact order

Implementations must check in this order and report the **first** failure, so that independent
implementations give the same error code for the same input.

**A. Policy and request**
1. The policy's format and id are valid → `bad-policy` / `policy-altered`
2. The verifier gave the content or its SHA-256 → `needs-content`
3. The bundle's format is valid and its policy id equals the policy's → `wrong-policy`

**B. Statement (checked once, before any signature)**
4. Fields valid, exactly as in §2 → `bad-statement`; `v` = 1 → `legacy-v1` (unless the verifier explicitly allows v1)
5. `statement.policy` equals the policy id → `wrong-policy`
6. `not_after` ≠ 0 → `no-expiry`
7. `statement.sha256` equals the expected SHA-256 → `wrong-content`
8. `statement.network` equals the verifier's network → `wrong-network`
9. `time` ≤ now + 300 seconds → `not-yet-valid`
10. now ≤ `not_after` → `expired`
11. If there is an anchor:
    - a chain view was given → `anchor-unchecked`
    - `anchor.height` ≤ tip → `anchor-in-future`
    - tip − `anchor.height` ≤ `anchor.window` → `anchor-too-old`
    - the chain view knows that height → `anchor-unchecked`
    - `hash_at(anchor.height)` = `anchor.hash` → `anchor-mismatch`

**C. Signatures (in bundle order)**
12. Every signature's statement is byte-identical to the bundle's → `mixed-statements`
13. A signer not in the policy is skipped, never counted. A policy signer with a different public key → `key-substitution`
14. Format → `not-a-signature`; suite → `unsupported-suite`; lengths → `damaged`; fingerprint → `signer-mismatch`; ML-DSA → `bad-signature`
15. A signer appearing twice counts once.

**D. Result**
16. At least `need` different policy signers are valid → `below-threshold`
17. `policy id : nonce` is not in the ledger → `replay`; on success it is added to the ledger

**A lone signature (no bundle)** is checked in this order:

1. the format checks of step 14 (`not-a-signature`, `unsupported-suite`, `damaged`, `signer-mismatch`);
2. if the verifier names the keys it trusts, the signer must be one of them → `untrusted-key`;
3. the statement (step 4). v1 is accepted here, because a lone v1 signature still proves who signed what;
4. ML-DSA → `bad-signature`;
5. the content, when the verifier gives it (step 7);
6. for v2, steps 8 to 11.

All approvers in a bundle sign one statement, byte for byte. The first approver creates it, and the others
co-sign that exact statement (`rba2 sign --cosign FIRST.sig`), after checking that it is for the same content
and policy.

## 6. Error codes

| Code | Meaning |
|---|---|
| `bad-policy` | policy file malformed or threshold impossible |
| `policy-altered` | policy id or a key fingerprint does not match its contents |
| `needs-content` | the verifier did not say what it is approving |
| `wrong-policy` | the bundle or the statement is for a different policy |
| `bad-statement` | missing, extra or invalid statement fields |
| `legacy-v1` | v1 approval: binds no policy, network or expiry |
| `no-expiry` | approval with `not_after` = 0 |
| `wrong-content` | genuine signature, different content |
| `wrong-network` | the statement is for another network |
| `not-yet-valid` | the statement's time is in the future (beyond 300 s of skew) |
| `expired` | after `not_after` |
| `anchor-unchecked` | the statement is anchored, but no chain view was given |
| `anchor-in-future` | the anchored height is above the verifier's tip |
| `anchor-too-old` | the anchored block is more than `window` blocks behind the tip |
| `anchor-mismatch` | wrong hash at that height (another chain, or a fork) |
| `mixed-statements` | the signatures sign different statements |
| `key-substitution` | a policy signer's id with a different public key |
| `not-a-signature`, `unsupported-suite`, `damaged`, `signer-mismatch` | malformed signature |
| `untrusted-key` | lone signature by a key the verifier does not trust |
| `bad-signature` | the ML-DSA check fails |
| `below-threshold` | fewer than `need` valid policy signers |
| `replay` | this approval was already accepted |

## 7. Test vectors

The vectors will use the recorded fixtures in `test-vectors/chlohen-pq/chain/`. These are real Zcash
blocks from the Zebra repository's own test vectors, checked by `check_chain.py`: every hash is recomputed
from its header, every link to the previous block is checked, and each genesis hash is confirmed. Anyone
can also compare them with their own node: `check_chain.py --rpc URL`.

**Positive.** A 2-of-3 approval on Testnet, anchored at height 280000 with a window of 10. The chain view's
tip is 280001, at a fixed `now`. It must verify. The same approval, with a ledger, verifies exactly once.

**Negative: approvals that verify cryptographically but must be refused, each with its expected code.**

| Case | Data | Code |
|---|---|---|
| anchor hash from height 279999 placed at height 280000 | real Testnet hashes | `anchor-mismatch` |
| Mainnet block 5's hash at Testnet height 5 | real hashes from both chains | `anchor-mismatch` |
| statement for Testnet, verifier on Mainnet | network ids | `wrong-network` |
| anchor at height 2, tip 10, window 5 | Testnet 0 to 10 | `anchor-too-old` |
| anchor at height 10, chain view ending at 5 | Testnet 0 to 5 | `anchor-in-future` |
| anchored, no chain view given | none | `anchor-unchecked` |
| signatures for policy A, presented under policy B with the same keys | two policies | `wrong-policy` |
| the same accepted bundle presented a second time | ledger | `replay` |
| `now` after `not_after` / time ahead of `now` | fixed clocks | `expired` / `not-yet-valid` |
| `not_after` = 0 in a bundle | none | `no-expiry` |
| a v1 bundle | v1 vector | `legacy-v1` |
| no expected content | none | `needs-content` |
| one valid signature of a 2-of-3 | none | `below-threshold` |
| a policy signer's id with another key | none | `key-substitution` |
| one signature over a different nonce | none | `mixed-statements` |
| a flipped signature bit | none | `bad-signature` |

**Format.** The vectors are in `test-vectors/chlohen-pq/chlohen-pq-sign-v2.json`: 25 cases, each
`{inputs: {kind, bundle or signature, policy, expect_sha256, network, now, chain: {fixture, tip}, repeat},
expected: [{ok, code or signed_by}]}`. A `repeat` case runs twice against one ledger. ML-DSA signing is
randomised, so signatures are recorded once (verify-only). Besides the cases above, they cover a policy
altered without changing its id, a statement with an extra field, a valid signature from a key outside the
policy (ignored, not counted), and a valid and an untrusted lone signature. The draft Python and browser
verifiers both return the expected result for every case (`make_sign_v2_vectors.py`,
`browser/test_sign_v2_vectors.mjs`).

Fresh NU8-era Testnet blocks (NU8 activated on Testnet at height 4,726,000) can be added with the same
checker before the vectors are frozen, recorded from a Testnet node.

## 8. Open questions for review

1. **Network id.** Is the genesis-derived id (§3) right? Should it also bind the consensus branch id, so an
   approval cannot survive a network upgrade it was not meant for?
2. **Encoding.** Canonical JSON keeps v1 tooling. Would a fixed binary encoding suit hardware signers better?
3. **Expiry and anchors.** Should approvals have a maximum lifetime (for example 30 days)? Should an anchor be
   mandatory whenever `network` is not `none`? What default window: about 1 hour of blocks (144 at
   25-second blocks)?
4. **Ledger.** Scope it per policy (as above) or globally? Entries can be pruned after `not_after` passes.
5. **Time.** Keep `time` beside the anchor, or rely on the anchor alone when one is present?
