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

**0.3.0: group ceremony.** Several people each throw dice or coins on their own device. Each page makes a secret
contribution c = SHA-256("chlohen-tnwg-ceremony-1|part|" ‖ 32 device bytes ‖ "|" ‖ throws record) and shows only its
commit code h = SHA-256("chlohen-tnwg-ceremony-1|commit|" ‖ c). When every commit code is in, each person sends c (the
reveal code). The coordinator's page checks every c against its h, refuses a repeated h, and makes the seed
SHA-256("chlohen-tnwg-ceremony-1|seed|" ‖ count ‖ every c, sorted by h): unpredictable if any one person is honest, and
nobody can steer it after seeing the others. Whoever collects the reveal codes can compute the seed, as with any wallet
maker; the ceremony guarantees the randomness, not secrecy from the coordinator. The public file records the commit
codes only. `tnwg.py ceremony part` and `tnwg.py ceremony new` do the same on the command line.

**0.3.0: randomness check.** Typed throws (20 or more) are checked for signs that a person made them up: uneven
counts, too few or too many repeats, long runs, counting up or down. Each test warns at about 1 in 10,000 for real
dice; in testing, fair dice were flagged 16 times in 10,000 sequences and fair coins once. A warning never changes the
seed or blocks anything; it cannot prove randomness, only catch obvious patterns.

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
same toolchain give the same page byte for byte, whoever builds it. Compare its SHA-256 with the page on our site
and in the download. The toolchain is pinned, and `build.sh` checks it before building:

- **rustc 1.97.0**, with the `wasm32-unknown-unknown` target;
- **Ubuntu clang 18.1.3** (Ubuntu 24.04 package `clang-18` 1:18.1.3-1ubuntu1). The page's bytes depend on the C
  compiler too: secp256k1-sys builds libsecp256k1 for WebAssembly with clang. Apple's clang has no wasm32 target.

On macOS or another system, build in Ubuntu 24.04 with Docker:

    docker run --rm -it -v "$PWD/..":/src -w /src/web ubuntu:24.04 sh -c '
      apt-get update && apt-get install -y curl python3 clang-18 && ln -sf /usr/bin/clang-18 /usr/local/bin/clang &&
      curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.0 --target wasm32-unknown-unknown &&
      . ~/.cargo/env && ./build.sh'

`TNWG_ANY_TOOLCHAIN=1 ./build.sh` builds with other versions, but then the hash may differ.

## Tests

    python3 tests/test_web.py target/wasm32-unknown-unknown/release/chlohen_tnwg_web.wasm ..    # needs node; 72 checks
    python3 tests/browser_test.py tnwg-offline.html ..                                         # needs Playwright; 164 checks

`test_web.py` checks the browser build against the native tool (same fingerprint, viewing keys and addresses for
25 random device+dice draws) and against `tnwg.py` (it rebuilds the browser's sections, and gives the same 24 words).
`browser_test.py` drives the page in Chromium under its real policy, saves the files, rebuilds them with `tnwg.py`,
and checks that the page makes no network request.

Testnet by default; Mainnet only after confirming. Not independently audited. Apache-2.0 (see `../LICENSE`).

**0.3.3: full counts, old results cleared, both address conventions.** From forum feedback (zeckzodel):
- Coins start as a 16 x 16 grid of 256, all tails: flip real coins and tap each one that lands heads. Dice start at
  100, unthrown. Both are about 256 bits. − and + change the count by one; All, ½ and ⅓ set it quickly. The 3D tray
  shows as many as fit (24 on a wide screen); the grid holds them all. All tails claims no bits from you and says so:
  left like that, the seed comes from the device alone.
- Any change to the input (a die or coin, a roll, typed throws, the phrase, new device bytes, the mode, the sections
  or a holder's name) clears the wallet shown before, its files and its words, at once.
- The transparent address at index 0 is shown and recorded (`transparent_index0` in the public file), as well as the
  one at the unified address's index (the first index with a Sapling receiver). Both match BIP 44
  m/44'/1'/0'/0/i (Testnet, coin type 1); a Mainnet wallet (coin type 133) gives different addresses.
- The unified address is labelled Ironwood, Sapling and transparent: its shielded receiver is the Orchard type, and
  since NU6.3 payments to it go into the Ironwood pool (ZIP 229). No Bonsai keys are made.
- The footer says how to keep an exact copy: download the file (or Save link as) and check its SHA-256, not Save
  page as, which rewrites the page.
- Tests: tests/browser_test.py (92 checks) and tests/edge_test.py (31 checks, wide screen and phone with reduced motion).

**0.3.4: hold, reset, save.**
- A die or coin you set by hand (from a real throw) is held: Roll keeps it and rolls the rest. On a computer, hover
  any die or coin for its lock, to hold or release it without changing it; held ones show the lock and a gold ring.
- Reset, next to Roll: every die unthrown, every coin tails, nothing held (the count stays).
- Save, next to Copy, on every address: one text file per full address (shielded unified, transparent), with the
  public seed fingerprint and nothing secret. "Save the 24-word passphrase (secret)", next to its Copy, saves the
  seed phrase as one text file marked SECRET (and notes there is no extra BIP 39 passphrase).
- Tests: tests/browser_test.py 108 checks, tests/edge_test.py 31.

**0.3.5: spinners, the policy inside the file; Mainnet only as a separate preview build.**
- The released page makes Testnet keys only: the core refuses Mainnet ("testnet-only") even when asked with the
  acknowledgement, and the page has no Mainnet switch. `TNWG_MAINNET=1 ./build.sh` builds the separate Mainnet preview,
  for testing only (`tnwg-offline-mainnet-preview.html`, WebAssembly built with the `mainnet` feature); `cargo build
  --features mainnet` does the same for the command line. What the preview adds:
- Testnet / Mainnet switch at the top. The page always opens on Testnet. Choosing Mainnet asks every time (tick "I
  understand: real money, not independently audited, my own responsibility"), then shows a pulsing red band (still,
  with reduced motion) and Mainnet wording on every label, file and message. Mainnet files are named tnwg-MAINNET.*.
  Switching clears the wallet shown. An agent can switch only with `TNWG.setNetwork("mainnet", {acceptUnaudited: true})`;
  without it the page asks the person.
- Spinners, 3 to 16 sides (16 by default): 64 spins of a 16-sided spinner make about 256 bits (78 at 10 sides).
  They spin in place under a pointer; hold, Reset, All / ½ / ⅓, typing them in and group mode work as for dice.
  Spinners add no more randomness per bit than dice or coins, and real spinners are often uneven: the randomness check
  flags obvious bias, and the device's randomness is mixed in either way.
- The Content-Security-Policy is now inside the page too (a meta tag), so a downloaded copy, a copy opened from disk or
  one served from another host cannot reach the network either. The server header still adds frame-ancestors.
- The command line takes `--network mainnet --accept-unaudited`. The old guard that refused any argument containing
  "main" (so a folder called "domain" failed) is gone.
- Tests (released / preview): tests/browser_test.py 125 / 139, tests/test_web.py 68 / 76, test_tnwg.py 45 / 51, tests/edge_test.py 31 / 31.
  Each suite reports which build it tested; on the released build it checks Mainnet is refused at every layer.

**0.4.7: public card fix.** The public card no longer says the public file is too large for a QR code when it fits (reported by Anirudh on the Zcash forum, post 43).

**0.4.6: shorter buttons, one header row.** The throw button reads Throw, Flip or Spin; Help, Share tool and Check this file sit together in the header row; no gap above Make my wallet.

**0.4.5: spinners first, real tosses, and a ? until something is thrown.** The page now opens on 16-sided spinners (faces 0-F). Dice, coins and spinners show ? until they are rolled, flipped or spun, so nothing unthrown looks like a result; the first tap sets a 1 (or 0 on a spinner). One throw is enough to make a wallet. Dice and coins roll in from both sides, knock into each other and settle at different times; each die number has its own colour. Typing hex (0-F) works for spinners. The quick-count buttons are gone; the Roll button sits on the right in its own colour and pulses when pieces are held. "Check the mix by hand" shows the device bytes and the throw record that go into SHA-256, and checks the result a second time with the browser's own SHA-256. A "Check this file" button links to the download checks. The mix itself is unchanged, so the same throws still make the same wallet.

**0.4.4: the grid shows 1 for dice not thrown yet,** matching the dice on the tray; the dashed outline still marks
them as not thrown. Spinners not spun yet are drawn like the dice: clearly visible, pointing at 1, slightly faded.

**0.4.3: dice that look like dice, a visible resize handle.** Dice not thrown yet are drawn as real dice showing 1
(slightly faded) on the Dice and Group tabs, instead of plain blocks. The handle under the grid shows an up/down
arrow so it reads as something to drag.

**0.4.2: the grid in view, Reset restores the count, clearer dropdowns.** The grid of every die, coin or spin is now
always shown, a few rows tall, with a handle under it: drag it (or use the arrow keys, or Show all rows) to see every
row. Reset now also puts the count back to All (about 256 bits). Dropdown sections show a chevron and an Open / Close
label. Prompted by user feedback on the Zcash forum. Tests: tests/browser_test.py 164 checks, tests/edge_test.py 31,
tests/test_web.py 72, ../test_tnwg.py 49.

**0.4.1: birthday height, clearer import wording, pinned C compiler.** Every backup card prints a birthday height,
where a wallet app should start scanning: the network's height when this version was released (no wallet made with it
can be older), or a height you type (printed 100 blocks lower). A wallet split from an existing seed phrase gets no
guessed height, because it may be older than the cards: they say so, and print a height only if you type its original
one. The 1-of-1 Testnet card now says to import into a wallet app that supports Zcash Testnet (a Mainnet wallet shows
different addresses from the same words). The public card's QR code uses error correction M when the public file fits
in one code, else L with a line saying why (a typical public file is 2,446 bytes; M holds at most 2,331). `build.sh`
now checks the whole pinned toolchain, rustc 1.97.0 and Ubuntu clang 18.1.3, because the C compiler that builds
libsecp256k1 for WebAssembly shapes the page's bytes too. Thanks to the reviewer who rebuilt 0.4.0 and read the cards.

**0.4.0: printable backup cards, and a no-split option.** After a wallet is made, "Print backup cards" prints
one page per section (secret: the section text and a QR code holding exactly that text) and one public card (the
receiving addresses and the whole public file as a QR code), with plain rebuild steps on each. The QR codes are
drawn by our own encoder, written from ISO/IEC 18004 and tested against an independent decoder. The cards are
removed from the page when printing ends. Sections now start at "1 · no split" (1 of 1): one section, as
powerful as the 24 words, marked "Backup safety: low (not recommended)"; every choice now shows its backup
safety (low, fair or good). The command line accepts --sections 1 --need 1 too. "Need 1" with more than one
section is still refused: it would make several full copies of the wallet.

**0.3.9: the TAZ link points at the faucet's new address**, https://jacknrose.co.uk/faucet-taz (the old
/faucet address still redirects). Nothing else changed.

**0.3.8: the Jack n Rose colours, a tidier tray, and fixes from an audit.** The page uses the light colours of
jacknrose.co.uk (warm off-white, white cards, rose buttons); each address block is a solid light colour. Every
visible text passes WCAG AA contrast (checked by script). The Get Testnet TAZ button sits right after Group,
and its panel stays inside the window at any width, closes with Esc or a click outside, and is never printed.
The grid of every die, coin or spinner starts closed behind a small "▸ All 100 dice in a grid" toggle. On
very narrow phones (320 px) the mode tabs now wrap instead of pushing the page sideways (since 0.3.6).

**0.3.7: a Get Testnet TAZ button.** Beside the randomness tabs, a small button opens a panel with a link to
our faucet (https://jacknrose.co.uk/faucet: 1 TAZ per address every 24 hours, with its live balance and
stats) and our reserve address to send unused TAZ back to, with Copy. It is only a link: the page still makes
no connection of its own (the policy keeps `connect-src 'none'`), so it cannot show a balance. In the Mainnet
preview the button hides on Mainnet, because TAZ is Testnet money.

**0.3.6: one wallet reads as one wallet.**
- The 24-word passphrase switch is at the top of "Your wallet".
- Each receiving address is its own warm-coloured block (address 1 amber, address 2 coral), with a heading saying it is
  the same wallet, and one "Save both" button that saves the unified and transparent address together in one text file.
  The index 0 transparent address is a separate dashed yellow block marked "Separate", with its own Save.
- The tray shows the bits next to the count ("100 dice · 258 bits"); hover it for the formula (n × log₂ sides). The
  full mix stays in "The mix, step by step".
- Tests (released): tests/browser_test.py 131, tests/edge_test.py 31, tests/test_web.py 68.
