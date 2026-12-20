#!/usr/bin/env bash
# Build the macOS installer for Rob's DIODE Preflight.
#
# Produces:
#   dist/Rob's DIODE Preflight.app          (standalone app bundle)
#   dist/RobsDiodePreflight-<version>.pkg   (installer that drops the app in /Applications)
#
# Prerequisites:
#   - A Tk-capable Python 3.13 with the project + pyinstaller installed
#     (this repo's .venv-build, created from python@3.13)
#   - macOS pkgbuild/productbuild (built in)
#
# Run from the project root:
#   ./installer/macos/build-installer.sh
#
# NOTE: the .app/.pkg are NOT code-signed or notarized. Gatekeeper will warn on first
# open. To sign/notarize, supply an Apple Developer ID and use codesign + notarytool.

set -euo pipefail

VERSION="${VERSION:-0.1.0}"
APP_NAME="Rob's DIODE Preflight"
PKG_ID="io.etek.robs-diode-preflight"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VENV="$ROOT_DIR/.venv-build"
if [ ! -x "$VENV/bin/pyinstaller" ]; then
    echo "error: build venv with pyinstaller not found at $VENV" >&2
    echo "create it with a Tk-capable python 3.13:" >&2
    echo "  python3.13 -m venv .venv-build && .venv-build/bin/pip install -e '.[crypto]' pyinstaller" >&2
    exit 1
fi

echo ">> cleaning previous build output"
rm -rf build "dist/$APP_NAME.app" "dist/${APP_NAME}.app"

echo ">> building .app with PyInstaller"
"$VENV/bin/pyinstaller" --noconfirm --clean installer/macos/RobsDiodePreflight.spec

APP_PATH="dist/$APP_NAME.app"
if [ ! -d "$APP_PATH" ]; then
    echo "error: expected app bundle not found at $APP_PATH" >&2
    exit 1
fi

echo ">> building installer .pkg (installs into /Applications)"
PKG_OUT="dist/RobsDiodePreflight-${VERSION}.pkg"
pkgbuild \
    --install-location /Applications \
    --component "$APP_PATH" \
    --identifier "$PKG_ID" \
    --version "$VERSION" \
    "$PKG_OUT"

# Copy the team install guide + quarantine helper next to the artifacts so they
# travel with the .pkg when shared.
cp installer/macos/INSTALL-TEAM.md dist/INSTALL-TEAM.md 2>/dev/null || true
cp installer/macos/unquarantine.command dist/unquarantine.command 2>/dev/null || true
chmod +x dist/unquarantine.command 2>/dev/null || true

echo ""
echo ">> done:"
echo "   app: $APP_PATH"
echo "   pkg: $PKG_OUT"
echo "   guide: dist/INSTALL-TEAM.md  helper: dist/unquarantine.command"
echo ""
echo "The .pkg is unsigned; Gatekeeper will warn. To install anyway:"
echo "  - double-click, or: sudo installer -pkg \"$PKG_OUT\" -target /"
echo "  - if blocked: right-click the .pkg > Open, or run"
echo "      xattr -dr com.apple.quarantine \"$PKG_OUT\""
