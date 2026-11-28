#!/usr/bin/env bash
# Builds the Rust core (crates/tv-ffi) as a static library for macOS.
# Run by Xcode before compiling (see apple/project.yml), or by hand.
#
#   scripts/build-apple.sh            # architectures from $ARCHS (Xcode) or both
#   TV_PROFILE=debug scripts/build-apple.sh
set -euo pipefail

cd "$(dirname "$0")/.."
# Xcode runs scripts with a minimal PATH.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

PROFILE="${TV_PROFILE:-release}"
FLAG=$([ "$PROFILE" = release ] && echo --release || true)
ARCHS="${ARCHS:-arm64 x86_64}"

libs=()
for arch in $ARCHS; do
  case "$arch" in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *) echo "unsupported arch $arch" >&2; exit 1 ;;
  esac
  rustup target add "$target" >/dev/null 2>&1 || true
  cargo build -p tv-ffi $FLAG --target "$target"
  libs+=("target/$target/$PROFILE/libtv_ffi.a")
done

out=apple/Core/lib
mkdir -p "$out"
if [ "${#libs[@]}" -gt 1 ]; then
  lipo -create "${libs[@]}" -output "$out/libtv_ffi.a"
else
  cp "${libs[0]}" "$out/libtv_ffi.a"
fi
echo "built $out/libtv_ffi.a ($ARCHS, $PROFILE)"
