# ChloHen TNWG — offline browser edition

The same wallet maker as `chlohen-tnwg`, compiled to WebAssembly and packed into **one HTML file** that works
with the network switched off. Live copy: https://jacknrose.co.uk/tnwg/offline (the download is the same file,
byte for byte, so you can compare SHA-256).

**Your dice.** Roll in the page, or throw real six-sided dice and enter them (any number, up to 1000). The seed is

    SHA-256("chlohen-tnwg-mix-1|system|" ‖ 32 device bytes)  XOR  SHA-256("chlohen-tnwg-mix-1|dice|" ‖ "d6:3,6,1,4")

so it is uniformly random if *either* source is. About 100 real throws carry as much randomness as the device's
32 bytes. The command line has the same option: `python3 tnwg.py new --out DIR --dice "3 6 1 4"`.

**0.2.1: one page, three sources.** *Dice*: roll in the page (3D dice that tumble and settle on fair values from
`crypto.getRandomValues`), tap a die to match a real throw, or type up to 1000 throws. *Coins*: flip in the page or
type `H T H` or bits `1 0 1`; a flip is recorded as a two-sided die (`d2:1,2,1`, heads 1, tails 2), so `tnwg.py --dice
"1 2 1" --sides 2` and `tnwg.py --coins "H T H"` give the same seed. *Seed phrase*: type an existing 24-word phrase
(every word is checked against the BIP 39 list as you type, with suggestions) and split it into sections as it is,
like `tnwg.py new --phrase-stdin`.

**Check the mix by hand.** A switch shows both SHA-256 halves and their XOR (the seed), with the shell commands that
recompute them. Those values are secret and are cleared when you switch it off.

**Copy and share.** Copy buttons for addresses, the record, the fingerprint, the public file, each section and the
words. Share buttons (your device's share sheet, WhatsApp, Telegram, email; Signal, Discord and Slack copy the text to
paste) only ever carry your address or the page link, never a section or the words.

**0.2.2: the AI-Rose mark.** The header shows the round Union Jack from the Jack n Rose AI Chat; its sections move
at random while the page works (on load, while dice or coins are thrown, and when a wallet is made), which also tells you
the page was made with AI assistance (it carries that as its accessible label).

**For AI agents.** Everything is also a call on `window.TNWG`: `state()`, `setMode()`, `setThrows()`, `roll()`,
`setPhrase()`, `check()`, `setSections()`, `make()` and `call()` (the raw JSON interface below). Status is in
`body[data-state]`.

**Same files as `tnwg.py`.** The page writes `tnwg.public.json` and `tnwg.section-N.json` in the same formats,
and its ChloHen sections use the same GF(2⁸) Shamir code, so either tool can rebuild the other's wallets.

**Offline by construction.** The WebAssembly module has no imports, so it cannot call the network or the page.
All randomness comes from the page (`crypto.getRandomValues`), and the module refuses to ask the system for any.
The served page's security policy allows only its own two hashed inline blocks and blocks every connection
(`connect-src 'none'`).

## Build

    rustup target add wasm32-unknown-unknown
    ./build.sh            # writes tnwg-offline.html and tnwg-offline.html.csp

`build.sh` is reproducible: it builds in one fixed folder and removes folder paths, so the same source and the
same Rust version (1.97.0) give the same page byte for byte, whoever builds it. Compare its SHA-256 with the
page on our site and in the download.

## Tests

    python3 tests/test_web.py target/wasm32-unknown-unknown/release/chlohen_tnwg_web.wasm ..    # needs node; 36 checks
    python3 tests/browser_test.py tnwg-offline.html ..                                         # needs Playwright; 46 checks

`test_web.py` checks the browser build against the native tool (same fingerprint, viewing keys and addresses for
25 random device+dice draws) and against `tnwg.py` (it rebuilds the browser's sections, and gives the same 24 words).
`browser_test.py` drives the page in Chromium under its real policy, saves the files, rebuilds them with `tnwg.py`,
and checks that the page makes no network request.

Testnet only. Not independently audited. Apache-2.0 (see `../LICENSE`).
