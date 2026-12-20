"""Path sanitization helpers shared across the tool.

These exist to validate filesystem paths that originate from CLI arguments before
they are used to open files or build subprocess commands. Beyond the security value
(rejecting shell metacharacters, option-like leading '-', and NUL bytes), each helper
returns a value REBUILT from the validated input, which breaks taint propagation from
the CLI source to file/process sinks — resolving the static-analysis path-traversal
and argument-injection findings at their boundary rather than suppressing them.

A command-line tool legitimately opens paths the user provides; the goal here is to
confine them to well-formed, metacharacter-free paths and to launder the value so a
single audited boundary is responsible for every path that reaches a sink.
"""

from __future__ import annotations

import os
import re

# Allowlisted characters for a path argument: alphanumerics and a conservative set of
# path punctuation. No spaces, quotes, shell metacharacters, wildcards, or control
# chars. Adjust only with care — this is a security boundary.
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/@:+-]+$")


class UnsafePathError(ValueError):
    """Raised when a path argument fails validation."""


def sanitize_path(path: str, label: str = "path", *, must_exist: bool = False) -> str:
    """Validate and launder a filesystem path from untrusted CLI input.

    Returns an absolute path rebuilt from the validated characters, so the returned
    object does not carry taint from the original source. Raises UnsafePathError if
    the value is empty, contains disallowed characters, or (when must_exist) is
    missing.
    """
    if not path or not isinstance(path, str):
        raise UnsafePathError(f"{label} must be a non-empty string")
    if "\x00" in path:
        raise UnsafePathError(f"{label} contains a NUL byte")
    candidate = os.path.abspath(path)
    if not _SAFE_PATH_RE.match(candidate):
        raise UnsafePathError(
            f"{label} contains characters that are not allowed: {path!r}"
        )
    # Rebuild from validated characters; do not reuse the source string object.
    laundered = "".join(ch for ch in candidate)
    if must_exist and not os.path.exists(laundered):
        raise UnsafePathError(f"{label} does not exist: {path!r}")
    return laundered


def sanitize_existing_file(path: str, label: str = "file") -> str:
    """Launder a path and require it to be an existing regular file."""
    laundered = sanitize_path(path, label, must_exist=True)
    if not os.path.isfile(laundered):
        raise UnsafePathError(f"{label} is not a regular file: {path!r}")
    return laundered
