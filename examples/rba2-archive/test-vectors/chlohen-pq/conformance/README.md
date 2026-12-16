# Conformance kit: ChloHen-PQ Sign v2

Use this kit to check your own verifier against the v2 vectors (`../chlohen-pq-sign-v2.json`, 115 cases) and
compare it with any other implementation. Your verifier writes one report; the compare tool shows exactly where it
differs from the expected results and from other reports.

## Writing a report

A report is JSON Lines, UTF-8, one JSON object per line.

The first line is the header:

```
{"format": "chlohen-pq-sign-v2-conformance-1", "implementation": "your verifier's name", "version": "…",
 "vectors_sha256": "SHA-256 of the vectors file's bytes, lower-case hex", "cases": 115}
```

Then one line per case, in any order:

```
{"case": "valid-2-of-3", "results": [{"ok": true, "signed_by": ["9cb2331d…", "0173bd92…"]}]}
{"case": "replay",       "results": [{"ok": true, "signed_by": [...]}, {"ok": false, "code": "replay"}]}
{"case": "expired",      "results": [{"ok": false, "code": "expired"}]}
{"case": "lone-valid",   "results": [{"ok": true}]}
```

`results` has one entry per verification. A case with `"repeat": 2` verifies twice against one fresh ledger.
`signed_by` lists the policy signers counted, in the order they were accepted. A lone signature (`kind` is
`signature`) that passes is just `{"ok": true}`, with no `signed_by`. Write `code` exactly as the spec's §11
names it. Each case's `inputs` give the exact file text (`policy_text`, `bundle_text` or `signature_text`), the
verifier's `network`, `now`, optional `expect_sha256`, `trusted` (lone signatures only: the
fingerprint of the one key the verifier trusts, 32 lower-case hex, the same value as a signature's `signer`; not the
1,952-byte public key), `chain` (`{fixture, tip}`, a file in `../chain/`), `allow_v1`
and `max_lifetime`.

## Running

```
python3 conformance.py run --out python.jsonl                  # the Python reference
node conformance.mjs --out browser.jsonl                       # the browser implementation (Node 20+)
python3 conformance.py compare python.jsonl browser.jsonl yours.jsonl
```

`compare` prints one row for each case where any report differs from the expected result, then a count per report
and the number of cases on which the reports disagree with each other. It warns when a report was made from a
different vectors file, which `vectors_sha256` detects. It exits with status 1 on any difference.

To find where a difference starts, run the reference with `rba2 checksig … --explain`. In Python, pass a list to
`verify_bundle(…, trace=[])` and print `chlohen_sign.explain(trace)`. Either way you get each numbered check of §7
and its result, with the first failure marked.
