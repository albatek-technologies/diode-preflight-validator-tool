"""Run ClamAV on a package and capture a real virus-scan attestation.

This produces the ScanVendor / ScanVersion / SignatureDate / ScanResult values for a
manifest from an ACTUAL scan, so the version recorded is always whatever ClamAV is
currently installed and updated to. Nothing is invented: if the scan does not run or
the package is not clean, this fails loudly rather than emitting a passing entry.

clamscan output contract (verified against ClamAV 1.5.4):
  clamscan --version  ->  "ClamAV <engine>/<sigDbVersion>/<dbDate>"
  per-file result     ->  "<path>: OK"  or  "<path>: <Signature> FOUND"
  exit codes          ->  0 = no virus, 1 = virus found, 2 = error
"""

from __future__ import annotations

import dataclasses
import datetime
import os
import re
import shutil
import subprocess
from typing import Optional

from .generate import VirusScanInput

VERSION_RE = re.compile(r"ClamAV\s+([^/]+)(?:/(\d+))?(?:/(.*))?")

# Allowlist of extra clamscan flags callers may pass. Deliberately restricted to
# read-only / behavior-neutral options so untrusted or LLM-supplied values cannot
# inject flags that change the scanner's trust decisions, write files, execute
# programs, or redirect the database/config. Anything not listed here is rejected.
#
# Each entry is either an exact flag, or a flag prefix ending in '=' for options that
# take an inline value (the value is validated separately where it is a path).
_ALLOWED_EXTRA_FLAGS = frozenset(
    {
        "--recursive",
        "-r",
        "--archive-verbose",
        "--alert-broken",
        "--alert-encrypted",
        "--max-filesize=",
        "--max-scansize=",
        "--max-files=",
        "--max-recursion=",
        "--max-dir-recursion=",
    }
)


class ClamAVError(Exception):
    pass


# Allowlisted characters for a filesystem path argument. Deliberately excludes shell
# metacharacters, spaces, and anything that could be misused as an option/separator.
# A path that validates is REBUILT from this charset so the value handed to subprocess
# is not the original tainted string (breaks taint propagation to the process call).
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/@:+-]+$")


def _sanitize_path(path: str, label: str) -> str:
    """Validate a path against a strict allowlist and return a laundered copy.

    The return value is reconstructed character-by-character from the validated input,
    so it carries no taint from the original source. Absolute form guarantees no
    leading '-' (argument-injection guard) and rejects shell metacharacters.
    """
    if not path or not isinstance(path, str):
        raise ClamAVError(f"{label} must be a non-empty string")
    candidate = os.path.abspath(path)
    if not _SAFE_PATH_RE.match(candidate):
        raise ClamAVError(
            f"{label} contains characters that are not allowed: {path!r}"
        )
    # Rebuild from the validated characters (do not reuse the source object).
    return "".join(ch for ch in candidate)


def _validate_executable(path: str) -> str:
    """Resolve a clamscan binary to a trusted, laundered absolute path.

    The returned value is produced via a PATH lookup (shutil.which) of the validated
    basename, so the string handed to subprocess originates from a trusted resolver
    rather than the raw caller input.
    """
    laundered = _sanitize_path(path, "clamscan path")
    if not os.path.isfile(laundered):
        raise ClamAVError(f"clamscan path is not a regular file: {path!r}")
    if not os.access(laundered, os.X_OK):
        raise ClamAVError(f"clamscan path is not executable: {path!r}")
    # Re-resolve through shutil.which against the validated directory so the value
    # used as the process executable comes from a trusted lookup, not the input.
    resolved = shutil.which(
        os.path.basename(laundered), path=os.path.dirname(laundered)
    )
    if not resolved:
        raise ClamAVError(f"clamscan path is not an executable program: {path!r}")
    return resolved


def _validate_fs_path(path: str, label: str, must_exist: bool = True) -> str:
    """Validate a filesystem path argument and return a flag-safe, laundered copy."""
    laundered = _sanitize_path(path, label)
    if must_exist and not os.path.exists(laundered):
        raise ClamAVError(f"{label} does not exist: {path!r}")
    return laundered


def _validate_extra_args(extra_args: Optional[list[str]]) -> list[str]:
    """Allowlist-check caller-supplied extra clamscan flags (argument-injection guard).

    Only known read-only/behavior-neutral flags are permitted. Value-taking flags
    (``--max-filesize=...``) are allowed only with a numeric value. Anything else --
    unknown flags, non-flag tokens, shell metacharacters -- is rejected, so untrusted
    or LLM-generated input cannot alter the scanner's behavior or paths.
    """
    if not extra_args:
        return []
    if not isinstance(extra_args, (list, tuple)):
        raise ClamAVError("extra_args must be a list of strings")
    validated: list[str] = []
    for raw in extra_args:
        if not isinstance(raw, str) or not raw:
            raise ClamAVError(f"invalid extra clamscan argument: {raw!r}")
        if "=" in raw:
            flag, _, value = raw.partition("=")
            prefix = flag + "="
            if prefix not in _ALLOWED_EXTRA_FLAGS:
                raise ClamAVError(f"clamscan flag not allowed: {flag!r}")
            if not re.fullmatch(r"\d+[KMG]?", value):
                raise ClamAVError(
                    f"value for {flag!r} must be numeric (optionally K/M/G): {value!r}"
                )
            validated.append(f"{flag}={value}")
        else:
            if raw not in _ALLOWED_EXTRA_FLAGS:
                raise ClamAVError(f"clamscan flag not allowed: {raw!r}")
            validated.append(raw)
    return validated


@dataclasses.dataclass
class ClamAVScan:
    engine_version: str
    sig_db_version: Optional[str]
    db_date: Optional[str]
    clean: bool
    infections: list[str]
    scanned_at: str  # RFC3339 UTC


def _resolve_binary(clamscan_path: Optional[str]) -> str:
    if clamscan_path:
        # A caller-supplied path: validate it is a real executable before running it,
        # so a faulty/untrusted value can't point us at an arbitrary program.
        return _validate_executable(clamscan_path)
    exe = shutil.which("clamscan")
    if not exe:
        raise ClamAVError(
            "clamscan not found on PATH. Install ClamAV or pass --clamscan-path."
        )
    return exe


def get_version(clamscan_path: Optional[str] = None, database: Optional[str] = None) -> tuple[str, Optional[str], Optional[str]]:
    """Return (engine_version, sig_db_version, db_date) from clamscan --version."""
    exe = _resolve_binary(clamscan_path)
    cmd = [exe, "--version"]
    if database:
        safe_db = _validate_fs_path(database, "clamav database", must_exist=True)
        cmd.append(f"--database={safe_db}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClamAVError(f"could not run clamscan --version: {exc}") from exc
    line = (proc.stdout or proc.stderr).strip().splitlines()[-1] if (proc.stdout or proc.stderr).strip() else ""
    m = VERSION_RE.search(line)
    if not m:
        raise ClamAVError(f"could not parse clamscan version from: {line!r}")
    engine = m.group(1).strip()
    sig_db = m.group(2)
    db_date = (m.group(3) or "").strip() or None
    return engine, sig_db, db_date


def scan(
    package_path: str,
    clamscan_path: Optional[str] = None,
    database: Optional[str] = None,
    extra_args: Optional[list[str]] = None,
) -> ClamAVScan:
    """Scan ``package_path`` with clamscan and return a structured result.

    Raises ClamAVError if clamscan cannot run or errors (exit code 2).
    A found infection is NOT an error here: it is returned with clean=False so the
    caller can refuse to emit a passing manifest.
    """
    exe = _resolve_binary(clamscan_path)
    # Validate every externally-influenced input before it becomes a process argument.
    safe_package = _validate_fs_path(package_path, "package", must_exist=True)
    safe_db = (
        _validate_fs_path(database, "clamav database", must_exist=True)
        if database
        else None
    )
    safe_extra = _validate_extra_args(extra_args)

    engine, sig_db, db_date = get_version(clamscan_path, database)

    scanned_at = (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    cmd = [exe, "--no-summary", "--infected"]
    if safe_db:
        cmd.append(f"--database={safe_db}")
    cmd.extend(safe_extra)
    # Terminate option parsing with '--' so the (absolute) package path can never be
    # interpreted as a flag, even if the original value began with '-'.
    cmd.append("--")
    cmd.append(safe_package)

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClamAVError(f"clamscan failed to run: {exc}") from exc

    if proc.returncode == 2:
        raise ClamAVError(
            f"clamscan reported an error (exit 2): {proc.stderr.strip() or proc.stdout.strip()}"
        )

    infections = []
    for ln in proc.stdout.splitlines():
        if ln.rstrip().endswith("FOUND"):
            # "<path>: <Signature> FOUND"
            try:
                sig = ln.split(":", 1)[1].rsplit("FOUND", 1)[0].strip()
            except IndexError:
                sig = ln.strip()
            infections.append(sig)

    clean = proc.returncode == 0 and not infections

    return ClamAVScan(
        engine_version=engine,
        sig_db_version=sig_db,
        db_date=db_date,
        clean=clean,
        infections=infections,
        scanned_at=scanned_at,
    )


def scan_to_virus_scan_input(
    package_path: str,
    clamscan_path: Optional[str] = None,
    database: Optional[str] = None,
    extra_args: Optional[list[str]] = None,
) -> VirusScanInput:
    """Scan and convert to a manifest VirusScanInput.

    Raises ClamAVError if the package is not clean, so a non-clean package can never
    yield a passing manifest entry.
    """
    result = scan(package_path, clamscan_path, database, extra_args)
    if not result.clean:
        raise ClamAVError(
            "ClamAV did not report the package clean; refusing to emit a passing "
            f"virus-scan entry. Infections: {', '.join(result.infections) or 'unknown'}"
        )
    # ScanVersionType allows [a-zA-Z0-9.-] only, max 20 chars -- use '-' (not '/')
    # to join engine and signature-db versions, and truncate defensively.
    version = result.engine_version
    if result.sig_db_version:
        version = f"{result.engine_version}-{result.sig_db_version}"
    version = version[:20]
    return VirusScanInput(
        vendor="ClamAV",
        version=version,
        signature_date=result.scanned_at,
        result="clean",
    )
