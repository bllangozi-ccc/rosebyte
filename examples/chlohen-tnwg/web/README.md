# ChloHen TNWG — offline browser edition

The same wallet maker as `chlohen-tnwg`, compiled to WebAssembly and packed into **one HTML file** that works
with the network switched off. Live copy: https://jacknrose.co.uk/tnwg/offline (the download is the same file,
byte for byte, so you can compare SHA-256).

**Your dice.** Roll in the page, or throw real six-sided dice and enter them (any number, up to 1000). The seed is

    SHA-256("chlohen-tnwg-mix-1|system|" ‖ 32 device bytes)  XOR  SHA-256("chlohen-tnwg-mix-1|dice|" ‖ "d6:3,6,1,4")

so it is uniformly random if *either* source is. About 100 real throws carry as much randomness as the device's
32 bytes. The command line has the same option: `python3 tnwg.py new --out DIR --dice "3 6 1 4"`.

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

    python3 tests/test_web.py target/wasm32-unknown-unknown/release/chlohen_tnwg_web.wasm ..    # needs node; 20 checks
    python3 tests/browser_test.py tnwg-offline.html ..                                         # needs Playwright; 18 checks

`test_web.py` checks the browser build against the native tool (same fingerprint, viewing keys and addresses for
25 random device+dice draws) and against `tnwg.py` (it rebuilds the browser's sections, and gives the same 24 words).
`browser_test.py` drives the page in Chromium under its real policy, saves the files, rebuilds them with `tnwg.py`,
and checks that the page makes no network request.

Testnet only. Not independently audited. Apache-2.0 (see `../LICENSE`).
