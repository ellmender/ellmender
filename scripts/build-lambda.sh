#!/usr/bin/env bash
# Builds the supervisor for AWS Lambda (provided.al2023, arm64) as target/lambda/supervisor.zip,
# containing the single executable `bootstrap`. Needs the aarch64-unknown-linux-gnu Rust target
# and an aarch64 cross linker (Debian/Ubuntu: gcc-aarch64-linux-gnu), or run it on an arm64 host.
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-unknown-linux-gnu
if [ "$(uname -m)" != aarch64 ]; then
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}
fi
cargo build --release --locked -p ellmender-supervisor --target "$target"
bin=target/$target/release/ellmender-supervisor

# Amazon Linux 2023 has glibc 2.34; refuse binaries that need newer symbols.
objdump=$(command -v aarch64-linux-gnu-objdump || command -v objdump)
newest=$($objdump -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
if [ "$(printf '%s\n2.34\n' "$newest" | sort -V | tail -1)" != 2.34 ]; then
  echo "binary needs glibc $newest, but provided.al2023 has 2.34; build on an older distribution" >&2
  exit 1
fi

out=target/lambda
rm -rf "$out" && mkdir -p "$out"
cp "$bin" "$out/bootstrap"
(command -v aarch64-linux-gnu-strip >/dev/null && aarch64-linux-gnu-strip "$out/bootstrap") || true
python3 - "$out" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
info = zipfile.ZipInfo("bootstrap", date_time=(1980, 1, 1, 0, 0, 0))  # reproducible
info.external_attr = 0o100755 << 16
info.compress_type = zipfile.ZIP_DEFLATED
with zipfile.ZipFile(os.path.join(out, "supervisor.zip"), "w") as z:
    z.writestr(info, open(os.path.join(out, "bootstrap"), "rb").read())
PY
sha256sum "$out/supervisor.zip"
