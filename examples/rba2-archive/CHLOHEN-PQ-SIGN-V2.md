# ChloHen-PQ Sign: statement v2

Status: **draft, revision 2 (13 December 2026), open for review**. Revision 2 settles the points raised in
review on [PR #1](https://github.com/bllangozi-ccc/rosebyte/pull/1) by Anirudh-712, including the eight places
where an independent implementation had to guess. Section 10 maps each review point to the place it is handled.
The plan agreed on the Zcash community forum
([thread](https://forum.zcashcommunity.com/t/chlohen-pq-quantum-safe-key-backup-and-k-of-n-approval-alongside-bonsai/60057))
is: agree this text, then publish the verifier and the positive and negative vectors, which reviewers check
against their own code. This part is keyless: nothing here takes a seed.

Thanks to anggadzatma, Anirudh-712 and zeckzodel for the review that led to it. AiA (AI-assisted).

## 1. Why v2

A v1 signature (CHLOHEN-PQ-SIGN.md §3) covers the content hash, label, purpose, time, suite and signer.
It does **not** cover the approval policy, the network, an expiry or a nonce. So:

1. signatures collected under one policy can be put into a bundle for another policy listing the same keys;
2. an approval never expires and can be presented again later (replay);
3. nothing ties an approval to one chain;
4. `verify_bundle` can pass without the verifier stating what it is approving.

v2 binds all of these, and makes verifiers state what they expect.

## 2. Encoding and parsing

**Canonical JSON** is exactly as in v1 (CHLOHEN-PQ-SIGN.md §3): UTF-8, keys sorted by code point, no spaces,
every character from U+007F upwards written as `\uXXXX` in lower-case hex (U+007F, DEL, included: the v1 browser code left it raw, which made its signatures over such text fail in Python; fixed in revision 2) (surrogate pairs beyond the BMP),
the short escapes `\" \\ \b \f \n \r \t`, other control characters as `\u00XX`. Messages are always built from
the canonical form of the parsed value, never from the bytes received.

**Strict parsing.** Every file a verifier reads (policy, bundle, lone signature) is parsed as a whole with
these rules, before any other check:

| Input | Result |
|---|---|
| not valid JSON (RFC 8259), or not an object at the top | `bad-json` |
| an object with the same key twice, at any depth | `non-canonical` |
| a number that is not written as `0` or `[1-9][0-9]*` (so no sign, fraction, exponent or leading zero) | `non-canonical` |
| a string containing a lone surrogate (`\ud800` to `\udfff` not in a valid pair) | `non-canonical` |
| `NaN`, `Infinity` or any other non-JSON token | `bad-json` |
| objects and arrays nested more than 64 levels deep | `bad-json` |

The input must be UTF-8 without a byte-order mark; anything else is `bad-json`. A file that is not valid JSON is
`bad-json` even if it also contains a duplicate key or a non-canonical number: validity is decided first, over the
whole file. These refusals can only refuse; they never let one implementation read a different value from another.
Python's `json.loads` and JavaScript's `JSON.parse` both accept duplicate keys and `1.0` silently, so each
implementation needs a strict parser (the reference code has one on each side). Whitespace between tokens and
the choice of escapes inside strings are allowed: they cannot change the parsed value.

**Integers.** Every number in a statement, policy or bundle is an integer from 0 to 2^53 − 1. JSON `true`,
`false`, `null` and strings are never numbers. A number outside the range is `bad-statement` (or `bad-policy`).

**Text length** (`label`, `purpose`, policy `name`, signer `holder`) is counted in Unicode code points, not
UTF-16 units and not grapheme clusters. 300 × U+1F680 is 300.

**Hex** is lower case everywhere: `sha256`, `nonce`, `policy`, `anchor.hash`, the hex part of a network id,
fingerprints, public keys and signatures. Upper-case hex is invalid for its field.

## 3. The statement

```
statement = {
  "v":         2,
  "sha256":    64 hex, SHA-256 of what is approved (for a spend: the transaction or proposal bytes),
  "label":     text, 0 to 300 code points,
  "purpose":   text, 1 to 40 code points,
  "time":      integer, seconds since 1970 (UTC), the signer's clock,
  "nonce":     32 hex (16 random bytes), fresh for every statement,
  "policy":    64 hex, the full hash of the policy this approval is for (§5), or "" for a lone signature,
  "network":   a network id (§4), or "none",
  "not_after": integer; 0 means "never" and is refused in bundles; otherwise not_after >= time,
  "anchor":    null, or {"height": integer, "hash": 64 hex, "window": integer 1..100000}
}
message   = "CHLOHEN-PQ-SIG-v2\n" || canonical_json({"statement": statement, "suite": suite, "signer": fingerprint})
signature = ML-DSA.Sign(sk, message, ctx = "chlohen-pq-sign/v2")      (FIPS 204, pure mode, hedged)
```

- **Exact fields.** All ten fields are present, and no others. A field with the wrong type, range or form is
  `bad-statement`, and so is `not_after` ≠ 0 with `not_after` < `time`: a statement may not expire before it was made.
- **Anchor hash** is in display order (byte-reversed SHA-256d of the header), as `getblockhash` and explorers show it.
- **The signature file** keeps the v1 container `chlohen-pq-signature-1`: exactly
  `{format, suite, signer, public, statement, sig}`, where `statement` is a v1 or a v2 statement.

## 4. Network ids

A network id names a chain by its genesis block, so a label cannot be confused or spoofed:

```
network-id = prefix ":" 32 lower-case hex          prefix = [a-z][a-z0-9-]{0,15}
zcash:<first 32 hex characters of the genesis block hash, display order>
Zcash Mainnet  zcash:00040fe8ec8471911baa1db1266ea15d
Zcash Testnet  zcash:05a60a92d99d85997cce3b87616c089f
```

Other chains use their own prefix with their genesis hash in the same way. The literal `none` means the statement
is not for any chain, for example a signed backup file. The consensus branch id is deliberately **not** bound:
every pending approval would die at each network upgrade, and the anchor (§7) already separates forks.

## 5. Policies and bundles

```
policy = {"format": "chlohen-pq-policy-1", "name": 0..120 code points, "need": K,
          "signers": [{"key": 32 hex, "suite": "ml-dsa-65", "public": hex, "holder"?: 0..120 code points}, ...],
          "id": 32 hex}
policy hash = hex(SHA-256(canonical_json(policy without "id")))      (64 hex)
policy id   = the first 32 characters of the policy hash             (a display name)
bundle = {"format": "chlohen-pq-bundle-2", "policy": policy hash, "statement": statement, "signatures": [entries]}
```

The policy file format is unchanged from v1. A v2 statement and a v2 bundle carry the **full 64-hex policy hash**,
so two different policies cannot be crafted to share the value that is signed; the 32-hex `id` stays as a short
name. Signers are sorted by `key`, without duplicates, with 1 ≤ K ≤ N ≤ 64. A bundle has at most 256 entries.

All approvers in a bundle sign one statement, byte for byte. The first approver creates it, and the others co-sign
that exact statement (`rba2 sign --cosign FIRST.sig`) after checking that it is for the same content and policy.

## 6. What the verifier supplies

| Input | Required | Meaning |
|---|---|---|
| expected content, or its SHA-256 | always, for bundles | what the verifier is about to approve |
| network | yes (default `none`) | the network the verifier acts on |
| now | no (default: local clock) | the verifier's time; tests pass it explicitly |
| max lifetime | no (default 2,592,000 s = 30 days) | the longest `not_after` − `time` accepted in a bundle |
| chain view | if the statement has an anchor | `tip_height()` and `hash_at(height)` from the verifier's own node |
| ledger | recommended for bundles | approvals already accepted (§8) |

**The chain view is a small interface.** In live use it is the verifier's own node: Zebra's `getblockcount` and
`getblockhash`. In tests it is a recorded fixture of real blocks (`test-vectors/chlohen-pq/chain/`). A chain view
that has no block at a height says so (`hash_at` returns nothing); it never invents one. No implementation may
accept a placeholder hash.

## 7. Checks, in this exact order

Implementations check in this order and report the **first** failure, so that independent implementations give
the same code for the same input.

**0. Parsing.** The policy file, then the bundle file, are parsed strictly (§2) → `bad-json` / `non-canonical`.
A bundle file is well-formed as a whole, including entries that later turn out to belong to outsiders.

**A. Policy and request**
1. The policy, in this order:
   - its shape: exactly the fields in §5 with the right types, `format` known, lengths and hex valid, and every
     signer's `suite` is `ml-dsa-65` with a `public` of exactly 1952 bytes → `bad-policy`;
   - the `id` equals the first 32 characters of the policy hash → `policy-altered`;
   - each signer's `key` equals the fingerprint of its `public` (CHLOHEN-PQ-SIGN.md §2) → `policy-altered`;
   - signers strictly sorted by `key`, and 1 ≤ `need` ≤ N ≤ 64 → `bad-policy`.
2. The verifier gave the content or its SHA-256 → `needs-content`.
3. The bundle, in this order:
   - `format` is `chlohen-pq-bundle-1` → `legacy-v1` (unless the verifier allows v1, see §7.E);
   - shape: exactly `{format, policy, statement, signatures}`, `format` = `chlohen-pq-bundle-2`, `policy` 64 hex,
     `signatures` an array of at most 256 entries → `bad-bundle`;
   - `bundle.policy` equals the policy hash → `wrong-policy`.

**B. Statement** (the bundle's `statement`, checked once, before any signature)

4. Fields valid exactly as in §3 → `bad-statement` (a `v` of 1 here is `bad-statement`)
5. `statement.policy` equals the policy hash → `wrong-policy`
6. `not_after` ≠ 0 → `no-expiry`
7. `not_after` − `time` ≤ max lifetime → `lifetime-too-long`
8. `statement.sha256` equals the expected SHA-256 → `wrong-content`
9. `statement.network` equals the verifier's network → `wrong-network`
10. If `network` is not `none`, an anchor is present → `anchor-required`
11. `time` ≤ now + 300 seconds → `not-yet-valid`
12. now ≤ `not_after` → `expired`
13. If there is an anchor, in this order:
    - a chain view was given → `anchor-unchecked`
    - `anchor.height` ≤ tip → `anchor-in-future`
    - tip − `anchor.height` ≤ `anchor.window` → `anchor-too-old`
    - the chain view has a block at `anchor.height` → `anchor-unknown-height`
    - `hash_at(anchor.height)` = `anchor.hash` → `anchor-mismatch`

**C. Signatures**

14. **Membership.** An entry is a *candidate* only if it is an object whose `signer` is a string equal to the `key`
    of a policy signer. Every other entry (not an object, no string `signer`, or a signer outside the policy) is
    skipped: never counted, never a reason to refuse. Outsiders cannot veto a bundle.
15. Candidates are then checked **one entry at a time, in bundle order**, each through all of these before the next
    entry. The first failure in the first failing entry is the result:
    - exactly the six fields of `chlohen-pq-signature-1`, with `format` equal to `chlohen-pq-signature-1` →
      `not-a-signature`
    - `suite` is `ml-dsa-65` → `unsupported-suite`
    - `public` and `sig` are lower-case hex of exactly 1952 and 3309 bytes → `damaged`
    - `public` equals that policy signer's `public` → `key-substitution`
    - the canonical bytes of the entry's `statement` equal the canonical bytes of the bundle's `statement` →
      `mixed-statements` (compare canonical bytes, never parsed objects)
    - ML-DSA verification with context `chlohen-pq-sign/v2` → `bad-signature`
16. A signer appearing in several candidate entries is counted once.

**D. Result**

17. At least `need` different policy signers have valid entries → `below-threshold`
18. The ledger does not already hold this approval → `replay`. This is the last check, and one atomic
    check-and-insert (§8): a bundle refused at any earlier step never writes to the ledger.

**E. v1 bundles, when the verifier explicitly allows v1.** A `chlohen-pq-bundle-1` is checked with v1 rules:
steps 0 to 2; bundle shape with `format` = `chlohen-pq-bundle-1` and `policy` = the 32-hex policy id → `bad-bundle`
/ `wrong-policy`; the statement is a valid v1 statement → `bad-statement` (a v2 statement in a v1 bundle is `bad-statement`); content → `wrong-content`; steps 14 to 17
with an empty ML-DSA context and the v1 domain string. v1 has no network, expiry, anchor or nonce, so steps 5 to 7
and 9 to 13 and the ledger do not apply. Verifiers should not allow v1 for new approvals.

**F. A lone signature (no bundle)** is checked in this order:

1. parsing (§2) → `bad-json` / `non-canonical`;
2. the signature file: fields → `not-a-signature`; suite → `unsupported-suite`; hex and lengths → `damaged`;
   `fingerprint(public)` = `signer` → `signer-mismatch`;
3. if the verifier names the keys it trusts, the signer must be one of them → `untrusted-key`;
4. the statement: a valid v1 statement (CHLOHEN-PQ-SIGN.md §3) or a valid v2 statement (§3) → `bad-statement`.
   v1 is accepted here, because a lone v1 signature still proves who signed what;
5. ML-DSA with the context for its version (empty for v1, `chlohen-pq-sign/v2` for v2) → `bad-signature`;
6. the content, when the verifier gives it → `wrong-content`;
7. for v2, steps 9, 11, 12 and 13 (network, time, expiry, anchor). `no-expiry`, the lifetime limit,
   `anchor-required` and the ledger apply only to bundles.

A lone v2 signature whose `policy` is not `""` was made for a bundle. A verifier must show the policy and the
network it was made for, so that nobody reads it as a standalone approval.

## 8. Ledger

The ledger records accepted bundles, keyed by `policy hash ":" nonce` (both full-length, lower-case hex). Scope is
per policy. The check and the insert are one atomic operation, performed only after every other check has passed,
so two concurrent verifications of the same bundle cannot both succeed and a refused bundle never writes. An entry
is kept at least until `not_after` + 300 seconds; the lifetime limit (§6) keeps the ledger bounded. The nonce is 128
random bits, so a global ledger would also work; the key must use the full policy hash either way.

## 9. Domain separation and replay

This section states in one place what keeps an approval from being reused somewhere it was not meant for.

| Separation | Bound by |
|---|---|
| v2 from v1, and from any other protocol | the message prefix `CHLOHEN-PQ-SIG-v2\n` **and** the ML-DSA context `chlohen-pq-sign/v2` (v1 uses `CHLOHEN-PQ-SIG-v1\n` and an empty context), so the separation holds inside the signature itself, and against any other use of the same key |
| one suite or signer from another | `suite` and `signer` inside the signed message |
| one chain from another | the signed `network`, derived from the genesis block (§4); `wrong-network` |
| one fork from another | the optional `anchor`, checked against the verifier's own node; required in bundles when `network` is not `none` |
| one policy from another | the full 64-hex policy hash in the statement and the bundle; `wrong-policy` |
| one approval presented twice | the 128-bit `nonce`, the per-policy ledger and `not_after`; `replay`, `expired` |
| different content | `sha256`, compared with what the verifier says it is approving; `wrong-content` |

**Anchors near the tip.** An honest approval anchored to the newest block can become `anchor-mismatch` after a small
reorganisation. Anchor at least 10 blocks below your node's tip, and never fewer than 3 (the anchor depth wallets
use, ZIP 218); `rba2 sign --anchor auto` picks tip − 10. An anchor also shows roughly when an approval was signed.
The window is counted in blocks, not seconds, so no implementation needs a block-spacing table; if the block
spacing changes again, the same window covers a different length of time. The default window is 144 blocks, about
one hour at today's 25-second spacing.

**Encoding.** Canonical JSON is used for v2. A fixed binary encoding for hardware signers can come later under its
own domain string and context.

## 10. Review points and where they are handled

From the review on PR #1 (13 December 2026) and the follow-up after an independent verifier was written from this spec.

| Review point | Decision | Where |
|---|---|---|
| 1. Numbers (`true`, `1.0`, `"1"` read differently) | integers 0 to 2^53 − 1 only | §2, §3 |
| 2. Canonical form on input | strict parsing with `non-canonical`; messages built from the canonical form | §2 |
| 3. "Byte-identical" | compare canonical bytes, never parsed objects | §7 step 15 |
| 4. Hex case | lower case everywhere | §2 |
| 5. `not_after` before `time` | `bad-statement` | §3, §7 step 4 |
| 6. Strangers can veto | entries outside the policy are skipped before any signature check | §7 step 14 |
| 7. Two meanings of `anchor-unchecked` | new `anchor-unknown-height` | §7 step 13 |
| 8. ML-DSA context | `chlohen-pq-sign/v2` for v2; the text prefix is kept | §3, §9 |
| 9. Policy id length | full 64-hex policy hash in statements and bundles | §5 |
| 10. Ledger | atomic, last, never written on refusal, kept until `not_after` + 300 s | §7 step 18, §8 |
| 11. Anchors near the tip | at least 10 below the tip, never fewer than 3 | §9 |
| 12. Lone signature from a bundle | verifier shows its policy and network | §7.F |
| Open question 1, branch id | not bound | §4 |
| Open question 2, encoding | canonical JSON; binary later under its own domain | §9 |
| Open question 3, expiry and anchors | max lifetime setting (30 days default, `lifetime-too-long`); anchor required in bundles when `network` ≠ `none` (`anchor-required`); window 144 | §6, §7, §9 |
| Open question 4, ledger scope | per policy | §8 |
| Open question 5, time | kept | §3 |
| Correction: unknown-height vector | tip 100400, as suggested | §11 |
| Guess 1, v2 bundle format | `chlohen-pq-bundle-2` (a v1 bundle name would let v1 tooling misread a v2 bundle) | §5 |
| Guess 2, per signature or per step | one entry at a time, all checks, in bundle order | §7 step 15 |
| Guess 3, a non-object entry | skipped, like any entry that does not claim a policy signer (consistent with point 6) | §7 step 14 |
| Guess 4, counting characters | code points | §2 |
| Guess 5, network id grammar | `[a-z][a-z0-9-]{0,15}:` + 32 lower-case hex (prefix capped at 16 characters) | §4 |
| Guess 6, order inside step 1 | shape, id, fingerprints, then sorting and threshold, as you assumed | §7 step 1 |
| Guess 7, v1 bundles when allowed | policy, content, statement validity, signatures and threshold | §7.E |
| Guess 8, ledger key | full policy hash : nonce | §8 |

## 11. Error codes

| Code | Meaning |
|---|---|
| `bad-json` | a file is not valid JSON, or its top level is not an object |
| `non-canonical` | valid JSON that two parsers could read differently: a duplicate key, a number not in plain integer form, a lone surrogate |
| `bad-policy` | policy malformed, unsorted, or threshold impossible |
| `policy-altered` | policy id or a key fingerprint does not match its contents |
| `needs-content` | the verifier did not say what it is approving |
| `bad-bundle` | bundle malformed |
| `wrong-policy` | the bundle or the statement is for a different policy |
| `bad-statement` | missing, extra or invalid statement fields, including `not_after` before `time` |
| `legacy-v1` | a v1 bundle, and v1 is not allowed |
| `no-expiry` | bundle approval with `not_after` = 0 |
| `lifetime-too-long` | `not_after` − `time` exceeds the verifier's maximum lifetime |
| `wrong-content` | genuine signature, different content |
| `wrong-network` | the statement is for another network |
| `anchor-required` | a bundle for a network has no anchor |
| `not-yet-valid` | the statement's time is more than 300 s ahead of the verifier's clock |
| `expired` | after `not_after` |
| `anchor-unchecked` | the statement is anchored, but no chain view was given |
| `anchor-in-future` | the anchored height is above the verifier's tip |
| `anchor-too-old` | the anchored block is more than `window` blocks behind the tip |
| `anchor-unknown-height` | the chain view has no block at the anchored height |
| `anchor-mismatch` | wrong hash at that height (another chain, or a fork) |
| `not-a-signature`, `unsupported-suite`, `damaged` | malformed signature entry |
| `key-substitution` | a policy signer's key with a different public key |
| `signer-mismatch` | lone signature whose `signer` is not the fingerprint of its `public` |
| `mixed-statements` | a policy signer signed a different statement |
| `untrusted-key` | lone signature by a key the verifier does not trust |
| `bad-signature` | the ML-DSA check fails |
| `below-threshold` | fewer than `need` valid policy signers |
| `replay` | this approval was already accepted |

## 12. Test vectors and how they are checked

The vectors are in `test-vectors/chlohen-pq/chlohen-pq-sign-v2.json`: **115 cases**. Each gives its inputs as the exact
file text (so the strict-parsing cases can be expressed) and its expected result per verification: `{ok: true, signed_by}`
or `{ok: false, code}`. Every error code in §11 has at least one case. There are positive cases at every boundary (the
last value still accepted), pairs of faults that show which check wins, the corrected unknown-height case from the review
(anchor 500, tip 100400), and approvals anchored to real NU8-era Testnet blocks. ML-DSA signing is randomised, so
signatures are recorded once (verify-only).

The chain fixtures in `test-vectors/chlohen-pq/chain/` are real Zcash blocks. `check_chain.py` recomputes each hash from
its header, checks each link and genesis, and compares every block with a node. Mainnet blocks match a Zebra 7.2.0 node;
Testnet blocks match a Zebra 8.0.0-rc.1 node synced past NU8, including the NU8 activation block 4,726,000
(`0000192b58c1…bad04b6d`) and block 4,727,361 (`000007071846…`), where Zebra 8.0.0-rc.0 left public Testnet.

How the reference implementations are checked against the vectors and each other:

| Check | What it shows |
|---|---|
| Python and browser verifiers on all 115 vectors | both give exactly the expected result for every case |
| Differential fuzzing (`fuzz/differential_fuzz.py`): 100,000 mutated policies, bundles and lone signatures | the two implementations never disagree and never crash, on inputs nobody wrote by hand |
| Mutation testing (`fuzz/mutation_test.py`, `fuzz/mutation_test_js.py`): each check switched off or bent, one at a time | every mutant of either implementation changes at least one vector's result, so no check is untested |
| Ledger concurrency (`test_chlohen_sign.py`) | 64 concurrent claims from 16 processes, or 8 simultaneous verifications of one approval: exactly one succeeds |

**Checking your own implementation.** `test-vectors/chlohen-pq/conformance/` defines a small report format
(`chlohen-pq-sign-v2-conformance-1`, one JSON line per case) that any implementation can write, and a tool that compares
reports with the expected results and with each other, case by case. When results differ, the reference verifier's
explain trace (`rba2 checksig … --explain`, or `trace=` in Python) lists every numbered check of §7 with its result, so
the first step where two implementations part is visible.
