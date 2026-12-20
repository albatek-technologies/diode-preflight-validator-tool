#!/usr/bin/env bash
# Double-clickable helper for teammates: clears the macOS quarantine flag on
# Rob's DIODE Preflight so it opens without the Gatekeeper block.
#
# Usage: double-click this file in Finder, or run it from Terminal.

APP="/Applications/Rob's DIODE Preflight.app"

echo "Rob's DIODE Preflight — clear quarantine helper"
echo

if [ -d "$APP" ]; then
    echo "Clearing quarantine on: $APP"
    xattr -dr com.apple.quarantine "$APP" 2>/dev/null \
        && echo "Done. You can now open the app normally." \
        || echo "Could not clear (try: right-click the app > Open)."
else
    echo "App not found at: $APP"
    echo "Install the .pkg first, or drag the .app into /Applications, then re-run this."
fi

echo
read -r -p "Press Return to close."
