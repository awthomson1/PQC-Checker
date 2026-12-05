#!/usr/bin/env bash
# Builds the Lambda deployment zip (provided.al2023, x86_64): dist/pqc-check-api-lambda.zip
# Pass arm64 as $1 to build for Graviton instead.
set -euo pipefail
cd "$(dirname "$0")"
ARCH=${1:-x86_64}
case "$ARCH" in
  x86_64) TARGET=x86_64-unknown-linux-musl ;;
  arm64)  TARGET=aarch64-unknown-linux-musl ;;
  *) echo "usage: $0 [x86_64|arm64]" >&2; exit 1 ;;
esac
rustup target list --installed | grep -qx "$TARGET" || rustup target add "$TARGET"
if [ "$ARCH" = arm64 ] && [ "$(uname -m)" != aarch64 ]; then
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
fi
cargo build --release --target "$TARGET" --bin bootstrap
rm -rf dist && mkdir dist
cp "target/$TARGET/release/bootstrap" dist/bootstrap
chmod 755 dist/bootstrap
(cd dist && zip -qj pqc-check-api-lambda.zip bootstrap && rm bootstrap)
ls -lh dist/pqc-check-api-lambda.zip
