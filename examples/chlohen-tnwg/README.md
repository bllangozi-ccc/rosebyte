# ChloHen TNWG — Zcash Testnet wallet generator

**TNWG now has its own repository: https://github.com/bllangozi-ccc/chlohen-tnwg.** This copy is kept in step for the download zip.

ChloHen TNWG makes Zcash **Testnet** wallet keys whose seed only ever exists as ChloHen sections. Any `need` of the sections rebuild the seed in memory. The whole seed is never written to disk or shown, unless you ask for the 24 words to import into a Testnet wallet.

The keys and addresses come from the official Zcash key library (`zcash_keys` 0.17.0): unified addresses with Orchard-type (paid into the Ironwood pool since NU6.3, ZIP 229), Sapling and transparent receivers, plus the unified full and incoming viewing keys, using ZIP 32 / BIP 44 coin type 1. ChloHen only splits the 32-byte seed (Shamir over GF(2⁸), the same code as every ChloHen key). The released build has no Mainnet mode, and the command-line tool refuses any argument that asks for one (see Networks below for the separate preview build).

```
cargo build --release
python3 tnwg.py new --out WALLET --sections 3 --need 2 --holder 1=Rose --holder 2=PointSix
python3 tnwg.py derive WALLET/tnwg.public.json SECTION SECTION --count 5
python3 tnwg.py phrase WALLET/tnwg.public.json SECTION SECTION      # only on a machine you trust
```

`tnwg.public.json` holds the viewing keys, the addresses, the seed fingerprint (ZIP 32) and a check for each section. It contains no secret. A section that is altered or renumbered, comes from another seed, or doesn't rebuild the keys in the public file is refused, with a stable error code.

**With RoseByte.** Each section can be sent to its holder sealed to their quantum-safe ChloHen-PQ key (`rba2 pack DIR out.rba2 --seal-to KEY.public.json`). The public file can be signed with a ChloHen-PQ signing key (`rba2 sign`), so a holder who runs `rba2 checksig` can tell that no address in it has been swapped.

**Checks.** `cargo test --release` compares the derivation with the official zcash-test-vectors: all 60 unified-address rows, 36 viewing-key parts and 6 complete address strings match. The vectors are Mainnet, so the test runs the same code with Mainnet parameters. `python3 test_tnwg.py` runs 49 checks on the ChloHen side. The generated Testnet addresses were validated by a Zebra 8.0.0-rc.1 Testnet node (`validateaddress` / `z_validateaddress`), which also rejected a Mainnet address and a unified address with one character changed.

**Your own dice.** `python3 tnwg.py new --out DIR --dice "3 6 1 4"` mixes your dice throws into the system randomness (SHA-256 of each, XORed), so the seed is random if either source is. **Coins** work the same way: `--coins "H T H"` (or bits `"1 0 1"`), recorded as a two-sided die. **An existing phrase** can be split as it is: `echo "24 words" | python3 tnwg.py new --out DIR --phrase-stdin --sections 5 --need 3`. **A group ceremony** lets several people add randomness, each on their own machine: `python3 tnwg.py ceremony part --dice "..." --out reveal.txt` prints a commit code; when every commit code is in, put all commit and reveal codes in one file and run `python3 tnwg.py ceremony new --out DIR --codes FILE`. The seed is unpredictable if any one person is honest. The **offline browser edition** in `web/` does all of this in one HTML file with the network off: https://jacknrose.co.uk/tnwg/offline

**Bad-input test.** `python3 tests/robustness.py` (after `cargo build --release`) feeds 168 damaged seed inputs to the tool: misspelled, cut or doubled words; extra, unusual or hidden spaces; line breaks; capitals; swapped, missing, extra, repeated or reversed words; raw hex with too many or too few bits; punctuation, numbering, look-alike letters, accents, emoji, NUL bytes and broken text encoding. Every one must be refused with a clear error or give exactly the same keys as the clean phrase; a different wallet counts as a failure. Result on 14 Dec 2026: 168 cases, 0 failures (127 refused, 41 identical). It also replaces one word with each of the other 2,047 words: BIP 39's checksum refused 2,036 and let 11 through as different valid phrases, a limit every BIP 39 wallet shares. Suggested on the Zcash community forum.

**Not yet included.** Bonsai post-quantum transparent receivers (draft ZIPs, typecode 0x04). The official library has them only in its 0.18 pre-release (`pq-transparent`). We'll add them as an experimental option once the drafts and their test vectors settle.

**Networks.** The released build makes Testnet keys only: asking it for Mainnet is refused (`testnet-only`). A separate
Mainnet preview, for testing only, is built with the `mainnet` feature (`cargo build --features mainnet`,
`TNWG_MAINNET=1 web/build.sh`). In that build, Mainnet keys are made only when asked for by name, together with an
explicit acknowledgement that TNWG is not independently audited: `--network mainnet --accept-unaudited` on the command
line, `"network": "mainnet", "accept_unaudited": true` in the page's core, and in the page a confirmation every time
you switch. Public and section files record their network; a rebuild refuses to mix networks, and a file relabelled to
the other network fails the key check. The Mainnet derivation is the one the official test vectors check (they are
Mainnet), and both transparent conventions are cross-checked against an independent BIP 44 library on both networks.

Not independently audited. With Mainnet keys, make the wallet offline, keep the sections apart, check you can rebuild
it, and send a small amount first.

Licensed under the Apache License 2.0 (see `LICENSE` and `NOTICE`), so anyone can read, test and audit it freely.
