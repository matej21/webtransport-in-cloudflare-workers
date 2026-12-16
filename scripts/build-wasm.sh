#!/usr/bin/env bash
# Builds the Rust QUIC/HTTP/3 core for wasm32-unknown-unknown and generates the JS glue into pkg/.
# Needs: rustup target wasm32-unknown-unknown, clang with the wasm32 target (ring's C code),
# wasm-bindgen-cli matching the wasm-bindgen version in wasm/Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
want=$(grep -A1 '^name = "wasm-bindgen"$' wasm/Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
	echo "wasm-bindgen-cli $have does not match wasm-bindgen $want: cargo install wasm-bindgen-cli --version $want --locked" >&2
	exit 1
fi
cargo build --manifest-path wasm/Cargo.toml --release --target wasm32-unknown-unknown --locked
wasm-bindgen --target web --out-dir pkg wasm/target/wasm32-unknown-unknown/release/wtquic.wasm
ls -l pkg/wtquic_bg.wasm
