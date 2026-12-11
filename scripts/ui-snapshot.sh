#!/usr/bin/env bash
# Renders the macOS menu panel with sample data to PNGs (macOS only).
#   scripts/ui-snapshot.sh [out-dir]     # default: ui-snapshots
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-ui-snapshots}"
scripts/build-apple.sh   # reuses the build Xcode already made
mkdir -p target/ui-snapshot
xcrun swiftc -O -o target/ui-snapshot/snapshot \
  -target arm64-apple-macos13.0 \
  -import-objc-header apple/Shared/Runnet-Bridging-Header.h -I apple/Core \
  -L apple/Core/lib -lrunnet_ffi \
  -framework SystemConfiguration -framework Security \
  apple/Snapshot/main.swift apple/App/MenuView.swift apple/App/AppModel.swift \
  apple/App/ControlAPI.swift apple/Shared/*.swift
target/ui-snapshot/snapshot "$out"
