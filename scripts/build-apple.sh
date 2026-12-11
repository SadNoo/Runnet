#!/usr/bin/env bash
# Builds the Rust core (crates/runnet-ffi) as a static library for macOS.
# Run by Xcode before compiling (see apple/project.yml), or by hand.
#
#   scripts/build-apple.sh            # arm64 (Apple silicon) only
#   RUNNET_PROFILE=debug scripts/build-apple.sh
#   RUNNET_TAILSCALE=0 scripts/build-apple.sh   # without the built-in Tailscale (no Go needed)
#
# The built-in Tailscale node is Go code (crates/runnet-tailscale/go), so a Go
# toolchain is needed (`brew install go`); the exact Go version in its go.mod
# is downloaded automatically.
set -euo pipefail

cd "$(dirname "$0")/.."
# Xcode runs scripts with a minimal PATH.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

PROFILE="${RUNNET_PROFILE:-release}"
FLAG=$([ "$PROFILE" = release ] && echo --release || true)
# Apple silicon only: Intel Macs are not supported.
case "${ARCHS:-arm64}" in
  arm64) ;;
  *) echo "only arm64 (Apple silicon) is supported, got ARCHS=$ARCHS" >&2; exit 1 ;;
esac
target=aarch64-apple-darwin
rustup target add "$target" >/dev/null 2>&1 || true
FEATURES=$([ "${RUNNET_TAILSCALE:-1}" = 1 ] && echo "--features tailscale" || true)
cargo build -p runnet-ffi $FLAG $FEATURES --target "$target"

out=apple/Core/lib
mkdir -p "$out"
cp "target/$target/$PROFILE/librunnet_ffi.a" "$out/librunnet_ffi.a"
echo "built $out/librunnet_ffi.a (arm64, $PROFILE${FEATURES:+, tailscale})"
