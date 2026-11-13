#!/bin/bash
# Build RotorBar.app into build/ (ad-hoc signed) and check it decodes the test fixture.
#   ./build.sh            build only
#   ./build.sh --install  also copy the app to ~/Applications
set -euo pipefail
cd "$(dirname "$0")"

APP=build/RotorBar.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp Info.plist "$APP/Contents/Info.plist"
xcrun swiftc -swift-version 5 -parse-as-library -O -target arm64-apple-macos13.0 RotorBar.swift -o "$APP/Contents/MacOS/RotorBar"
codesign --force --sign - "$APP"

# --selftest decodes the file and exits before any UI starts
"$APP/Contents/MacOS/RotorBar" --selftest fixtures/inbox.json

if [ "${1:-}" = "--install" ]; then
  mkdir -p "$HOME/Applications"
  rm -rf "$HOME/Applications/RotorBar.app"
  cp -R "$APP" "$HOME/Applications/RotorBar.app"
  echo "installed to ~/Applications/RotorBar.app"
fi
