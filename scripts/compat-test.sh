#!/usr/bin/env bash
# End-to-end check that envelopes sealed by the browser code (site/envelope.js) open in Rust.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cargo build -q -p ellmender-supervisor
bin=target/debug/ellmender-supervisor
$bin keygen --out "$tmp/envelope.key" > "$tmp/supervisor-key.json"
node tests/js/compat.mjs "$tmp/supervisor-key.json" > "$tmp/envelope.txt"
$bin inspect --key "$tmp/envelope.key" --envelope "$tmp/envelope.txt"
