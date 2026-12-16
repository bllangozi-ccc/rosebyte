#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Reproducible build of the offline page: the same source and Rust version give the same file, byte for byte,
# whoever builds it. Rust's internal ids for a local crate depend on the folder it is built in, so the source is
# first copied to one fixed folder, and folder paths are removed from the compiled module.
# Pinned toolchain: the bytes depend on rustc AND on the C compiler that builds libsecp256k1 (secp256k1-sys) for
# WebAssembly. Releases are built on Ubuntu 24.04 with rustc 1.97.0 and Ubuntu clang 18.1.3 (package clang-18
# 1:18.1.3-1ubuntu1). TNWG_ANY_TOOLCHAIN=1 builds with other versions anyway (the hash may then differ).
set -e
CC_WASM=${CC_wasm32_unknown_unknown:-clang}
want() { echo "build.sh: $1"; if [ "${TNWG_ANY_TOOLCHAIN:-0}" != 1 ]; then echo "  (set TNWG_ANY_TOOLCHAIN=1 to build anyway; the SHA-256 may then differ from ours)"; exit 1; fi; }
rustc --version | grep -q '^rustc 1\.97\.0 ' || want "needs rustc 1.97.0, found: $(rustc --version)"
"$CC_WASM" --version 2>/dev/null | head -1 | grep -q 'Ubuntu clang version 18\.1\.3' || want "needs Ubuntu clang 18.1.3 as $CC_WASM, found: $("$CC_WASM" --version 2>/dev/null | head -1)"
"$CC_WASM" --print-targets 2>/dev/null | grep -q 'wasm32' || want "$CC_WASM has no wasm32 target (Apple clang has none): use the Docker recipe in README.md"
export CC_wasm32_unknown_unknown="$CC_WASM"
# TNWG_MAINNET=1 ./build.sh builds the Mainnet preview (for testing) as tnwg-offline-mainnet-preview.html instead.
if [ "${TNWG_MAINNET:-0}" = 1 ]; then FEAT="--features mainnet"; OUTNAME=tnwg-offline-mainnet-preview.html; FLAG=--mainnet; else FEAT=""; OUTNAME=tnwg-offline.html; FLAG=""; fi
cd "$(dirname "$0")"
HERE=$(pwd)
FIX=/tmp/chlohen-tnwg-reproducible
REG=${CARGO_HOME:-$HOME/.cargo}/registry/src
rm -rf "$FIX/chlohen-tnwg"
mkdir -p "$FIX/chlohen-tnwg"
(cd .. && tar --exclude=./target --exclude=./web/target --exclude=__pycache__ -cf - .) | (cd "$FIX/chlohen-tnwg" && tar -xf -)
(cd "$FIX/chlohen-tnwg/web" && CARGO_TARGET_DIR="$FIX/target" \
  RUSTFLAGS="--remap-path-prefix=$FIX/chlohen-tnwg=chlohen-tnwg --remap-path-prefix=$REG=registry" \
  cargo build --release --locked --target wasm32-unknown-unknown $FEAT)
mkdir -p target/wasm32-unknown-unknown/release
cp "$FIX/target/wasm32-unknown-unknown/release/chlohen_tnwg_web.wasm" target/wasm32-unknown-unknown/release/
python3 page/build.py page/template.html target/wasm32-unknown-unknown/release/chlohen_tnwg_web.wasm "$HERE/$OUTNAME" $FLAG
