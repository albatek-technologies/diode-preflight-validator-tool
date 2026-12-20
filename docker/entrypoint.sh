#!/bin/sh
# Entrypoint for the diode-preflight image.
#
# Responsibilities:
#   1. Optionally refresh the ClamAV signature database with freshclam.
#   2. Exec diode-preflight with the user's arguments.
#
# Database refresh is triggered by either:
#   - the --update-db flag as the FIRST argument, or
#   - the DIODE_UPDATE_DB=1 environment variable.
#
# The refresh is best-effort by default: if freshclam cannot reach the mirror (e.g.
# airgapped), the run continues using whatever DB is already present at
# /var/lib/clamav. Set DIODE_REQUIRE_DB_UPDATE=1 to make a failed update fatal.
#
# The ClamAV DB dir (/var/lib/clamav) should be a mounted volume to persist signatures
# across runs; otherwise each --update-db run re-downloads (~hundreds of MB).

set -eu

DB_DIR="${CLAMAV_DB_DIR:-/var/lib/clamav}"

# freshclam.conf location differs by distro: Debian uses /etc/clamav/freshclam.conf,
# UBI/EPEL uses /etc/freshclam.conf. Pick whichever exists.
if [ -f /etc/clamav/freshclam.conf ]; then
    FRESHCLAM_CONF=/etc/clamav/freshclam.conf
else
    FRESHCLAM_CONF=/etc/freshclam.conf
fi

update_db() {
    # The slim (ClamAV-free) image has no freshclam; skip gracefully there.
    if ! command -v freshclam >/dev/null 2>&1; then
        echo "diode-preflight: freshclam not present in this image (ClamAV-free build); "\
             "skipping DB update. Use the full image for --scan-with-clamav." >&2
        return 0
    fi
    echo "diode-preflight: refreshing ClamAV database with freshclam..." >&2
    if freshclam --config-file="$FRESHCLAM_CONF" --datadir="$DB_DIR" \
        --quiet 2>/tmp/freshclam.err; then
        echo "diode-preflight: ClamAV database updated." >&2
    else
        rc=$?
        echo "diode-preflight: freshclam failed (exit $rc):" >&2
        cat /tmp/freshclam.err >&2 || true
        if [ "${DIODE_REQUIRE_DB_UPDATE:-0}" = "1" ]; then
            echo "diode-preflight: DIODE_REQUIRE_DB_UPDATE=1 set; aborting." >&2
            exit "$rc"
        fi
        echo "diode-preflight: continuing with existing DB at $DB_DIR (if any)." >&2
    fi
}

# Consume a leading --update-db flag.
if [ "${1:-}" = "--update-db" ]; then
    shift
    update_db
elif [ "${DIODE_UPDATE_DB:-0}" = "1" ]; then
    update_db
fi

exec diode-preflight "$@"
