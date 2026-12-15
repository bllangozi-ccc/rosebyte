# ChloHen Pass v0.1 — specification

All signatures are ChloHen-PQ Sign v1 (`CHLOHEN-PQ-SIGN.md`): ML-DSA-65 over
`DOMAIN || canon({statement, suite, signer})`, where a statement is `{v, sha256, label, purpose, time}`.
`canon` is JSON with sorted keys, no spaces, ASCII. `digest(x)` = SHA-256 hex of `canon(x)`.

## Passport (`chlohen-pass-1`)

Body: `format`, `agent {name, operator, purpose, key, suite, public}`, `sponsors` (a ChloHen-PQ policy: signer public
keys and `need`), `actions` (sorted, unique), `risky` (a subset of actions), `issued`, `expires` (at most 366 days),
`id` = first 32 hex of `digest(body without id)`. The agent key must not be a sponsor.
Signatures: a ChloHen-PQ bundle; each sponsor signs `statement(sha256 = digest(body with id), purpose = "pass-sponsor")`.
Valid when: the id matches, the policy is intact, the bundle holds `need` different policy signers on that statement,
the time is before `expires`, and no valid revocation names the id.

## Proof (`chlohen-pass-proof-1`)

The site issues `challenge = {site, nonce (16 random bytes, hex), time}` and remembers it. The agent signs
`statement(sha256 = digest({challenge, passport: id}), purpose = "pass-proof")` with the passport's agent key. The
site checks against the challenge it issued (not the copy in the proof), refuses challenges older than 5 minutes and
refuses a nonce it has seen before.

## Gate

Request (`chlohen-gate-request-1`): `passport`, `action` (in `actions`), `details` (any JSON), `reason`, `created`,
`expires` (60 s to 7 days later), `nonce`, `id` (digest without id and agent_sig), `agent_sig` = the agent's signature
of `statement(sha256 = digest(request without agent_sig), purpose = "gate-request")`.

Decision: a sponsor signs `statement(sha256 = digest(full request), purpose = "gate-approve" | "gate-deny")`.
Status: decisions are checked against the passport's sponsor keys; forged or foreign ones are ignored. Any valid deny
= denied. Otherwise after `expires` = expired. Otherwise `need` different approvals = approved, giving a receipt
(`chlohen-gate-receipt-1`: the request and the approvals).

Executor (`check_receipt`): the passport verifies (including revocations it is given); the request is intact and signed
by the agent; the action and `canon(details)` equal what is about to be done; not expired; status of the receipt's
approvals plus every decision the executor can see is approved (so a later deny wins); the request id is not in the
spent ledger; then the id is appended to the ledger.

## Revocation (`chlohen-pass-revocation-1`)

`passport`, `reason`, and a bundle where `need` sponsors sign
`statement(sha256 = digest({revoke: id, reason}), purpose = "pass-revoke")`. A revocation that does not verify is
ignored, never trusted.

## Security notes

Every signature names its purpose, so an approval cannot be replayed as a sponsorship, a proof or a revocation.
A passport binds the risky list, so emptying it breaks the sponsors' signatures. The agent cannot approve: its key is
not in the policy, and the agent's MCP server has no approval tool.
