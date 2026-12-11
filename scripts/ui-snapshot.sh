#!/usr/bin/env bash
# Renders the macOS menu panel and menu bar item with sample data to PNGs,
# in English and Simplified Chinese, light and dark (macOS only).
#   scripts/ui-snapshot.sh APP OUT_DIR
# APP is a built Runnet.app (e.g. apple/build/Debug/Runnet.app); the tool runs
# from inside it so the asset catalog and translations are used.
set -euo pipefail
cd "$(dirname "$0")/.."
app="${1:?usage: scripts/ui-snapshot.sh path/to/Runnet.app out-dir}"
out="${2:-ui-snapshots}"
scripts/build-apple.sh   # reuses the build Xcode already made
xcrun swiftc -O -o "$app/Contents/MacOS/runnet-snapshot" \
  -target arm64-apple-macos13.0 \
  -import-objc-header apple/Shared/Runnet-Bridging-Header.h -I apple/Core \
  -L apple/Core/lib -lrunnet_ffi \
  -framework SystemConfiguration -framework Security \
  apple/Snapshot/main.swift apple/App/MenuView.swift apple/App/MenuBarLabel.swift \
  apple/App/AppModel.swift apple/App/ControlAPI.swift apple/Shared/*.swift
for lang in en zh-Hans; do
  "$app/Contents/MacOS/runnet-snapshot" "$out" -AppleLanguages "($lang)"
done
rm "$app/Contents/MacOS/runnet-snapshot"
