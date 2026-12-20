"""Shell out to the SDK's pyManifestGeneratorSigner to sign a generated manifest.

The signer scripts (signManifestUsingPrivatePublicKey.py / signManifestUsingKms.py)
require their own Python environment (boto3, json2xml, six, lxml, cryptography, ...),
which is separate from this tool's venv. They also require the INPUT manifest to
already be TDF-wrapped (root element tdf:TrustedDataObject) with a Binding present --
exactly the shape ``generate --format tdf`` produces. The signer canonicalizes the
StructuredStatement + ReferenceValuePayload and inserts the real signature into the
existing Binding.

This module does NOT reimplement signing. It orchestrates the official signer as a
subprocess and verifies the result.
"""

from __future__ import annotations

import dataclasses
import os
import re
import subprocess
import sys
from typing import Optional

# Script names within the signer package's cli/ directory.
SIGNER_SCRIPTS = {
    "priv-pub": "signManifestUsingPrivatePublicKey.py",
    "kms": "signManifestUsingKms.py",
}

# AWS region format (e.g. us-east-1, us-gov-west-1, us-isob-east-1).
_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")

# KMS key: an ARN or a key-id/alias. Kept to safe characters only.
_KMS_RE = re.compile(r"^(arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/[\w/-]+|[\w/-]+|alias/[\w/-]+)$")

# Signer subject/issuer strings embedded in the signature block. Restrict to the
# characters the manifest schema permits for such fields.
_SUBJECT_ISSUER_RE = re.compile(r"^[A-Za-z0-9 ._=,/@-]{1,256}$")


class _ValidationError(Exception):
    """Internal: raised by argument validators; surfaced as a SignResult error."""


@dataclasses.dataclass
class SignRequest:
    # Path to the extracted generator-signer-cli directory, OR directly to a signer
    # script. If a directory, --signer-method picks the script.
    signer_path: str
    method: str  # "priv-pub" | "kms"
    unsigned_tdf_path: str
    output_path: str
    python_exe: str = sys.executable
    region: str = "us-east-1"
    # priv-pub
    private_key: Optional[str] = None
    public_cert: Optional[str] = None
    passphrase: Optional[str] = None
    # kms
    kms_arn: Optional[str] = None
    issuer: Optional[str] = None
    subject: Optional[str] = None


@dataclasses.dataclass
class SignResult:
    ok: bool
    detail: str
    command: list[str]
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""


def _safe_path_arg(path: str, label: str, must_exist: bool) -> str:
    """Return an absolute path for a flag value so it can't be parsed as an option.

    Resolving to absolute guarantees no leading '-' (argument-injection guard).
    """
    if not path or not isinstance(path, str):
        raise _ValidationError(f"{label} must be a non-empty string")
    real = os.path.abspath(path)
    if must_exist and not os.path.isfile(real):
        raise _ValidationError(f"{label} not found: {path!r}")
    if real.startswith("-"):  # abspath won't produce this, but be explicit
        raise _ValidationError(f"{label} resolves to an invalid path: {path!r}")
    return real


def _safe_opt_value(value: str, label: str, pattern: "re.Pattern[str]") -> str:
    """Validate a free-form flag value against an allowlist pattern.

    Rejects anything that doesn't match (including values beginning with '-', which
    the patterns do not allow), closing the flag-injection-via-value vector.
    """
    if not isinstance(value, str) or not value:
        raise _ValidationError(f"{label} must be a non-empty string")
    if value.startswith("-"):
        raise _ValidationError(f"{label} must not begin with '-': {value!r}")
    if not pattern.match(value):
        raise _ValidationError(f"{label} has an invalid format: {value!r}")
    return value


def _validate_executable(path: str, label: str) -> str:
    """Resolve and confirm ``path`` is an existing, regular, executable file."""
    if not path or not isinstance(path, str):
        raise _ValidationError(f"{label} must be a non-empty string")
    real = os.path.realpath(path)
    if not os.path.isfile(real):
        raise _ValidationError(f"{label} is not a regular file: {path!r}")
    if not os.access(real, os.X_OK):
        raise _ValidationError(f"{label} is not executable: {path!r}")
    return real


def _resolve_script(signer_path: str, method: str) -> Optional[str]:
    """Resolve the signer script path from a dir or a direct script path."""
    if os.path.isfile(signer_path):
        return signer_path
    if os.path.isdir(signer_path):
        script = SIGNER_SCRIPTS.get(method)
        if not script:
            return None
        # The scripts live under <signer_path>/cli/ (or <signer_path> itself).
        candidates = [
            os.path.join(signer_path, "cli", script),
            os.path.join(signer_path, script),
            os.path.join(signer_path, "generator-signer-cli", "cli", script),
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
    return None


def _build_command(req: SignRequest, script: str, python_exe: str) -> list[str]:
    """Assemble the signer command with every flag value validated.

    ``python_exe`` and ``script`` are pre-validated by the caller. Path args are made
    absolute and free-form values are allowlist-checked, so untrusted or LLM-supplied
    inputs cannot inject additional flags or redirect the invocation.
    """
    cmd = [
        python_exe,
        script,
        "-m", _safe_path_arg(req.unsigned_tdf_path, "unsigned manifest", must_exist=True),
        "-o", _safe_path_arg(req.output_path, "output path", must_exist=False),
        "-r", _safe_opt_value(req.region, "region", _REGION_RE),
    ]
    if req.method == "priv-pub":
        cmd += [
            "-k", _safe_path_arg(req.private_key or "", "private key", must_exist=True),
            "-c", _safe_path_arg(req.public_cert or "", "public cert", must_exist=True),
        ]
        if req.passphrase is not None:
            # Passphrase is opaque; forbid a leading '-' so it can't become a flag,
            # but otherwise pass through (it is a secret value, not validated here).
            if req.passphrase.startswith("-"):
                raise _ValidationError("passphrase must not begin with '-'")
            cmd += ["-p", req.passphrase]
    elif req.method == "kms":
        cmd += ["-k", _safe_opt_value(req.kms_arn or "", "kms-arn", _KMS_RE)]
        if req.issuer:
            cmd += ["-i", _safe_opt_value(req.issuer, "issuer", _SUBJECT_ISSUER_RE)]
        if req.subject:
            cmd += ["-p", _safe_opt_value(req.subject, "subject", _SUBJECT_ISSUER_RE)]
    return cmd


def validate_request(req: SignRequest) -> Optional[str]:
    if req.method not in SIGNER_SCRIPTS:
        return f"--signer-method must be one of {sorted(SIGNER_SCRIPTS)}"
    if req.method == "priv-pub":
        if not req.private_key or not req.public_cert:
            return "priv-pub signing requires --private-key and --public-cert"
        for label, p in (("private key", req.private_key), ("public cert", req.public_cert)):
            if not os.path.isfile(p):
                return f"{label} file not found: {p}"
    if req.method == "kms" and not req.kms_arn:
        return "kms signing requires --kms-arn"
    if os.path.abspath(req.unsigned_tdf_path) == os.path.abspath(req.output_path):
        return "signed output path must differ from the unsigned input path"
    return None


def run_signer(req: SignRequest) -> SignResult:
    err = validate_request(req)
    if err:
        return SignResult(False, err, command=[])

    script = _resolve_script(req.signer_path, req.method)
    if not script:
        return SignResult(
            False,
            f"could not locate signer script for method {req.method!r} under "
            f"{req.signer_path!r}. Point --sign-with at the extracted "
            "generator-signer-cli directory or the signer script itself.",
            command=[],
        )

    # Validate the interpreter and the resolved script are real executables/files, and
    # build the command with each argument validated (argument-injection guard).
    try:
        python_exe = _validate_executable(req.python_exe, "signer python interpreter")
        safe_script = _safe_path_arg(script, "signer script", must_exist=True)
        cmd = _build_command(req, safe_script, python_exe)
    except _ValidationError as exc:
        return SignResult(False, str(exc), command=[])

    # The signer resolves sibling imports relative to its own cli/ dir; run with the
    # script's directory as cwd so its sys.path insert works.
    cwd = os.path.dirname(safe_script)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, cwd=cwd, timeout=1800
        )
    except FileNotFoundError as exc:
        return SignResult(False, f"could not launch signer: {exc}", command=cmd)
    except subprocess.TimeoutExpired:
        return SignResult(False, "signer timed out after 1800s", command=cmd)

    if proc.returncode != 0:
        return SignResult(
            False,
            f"signer exited with code {proc.returncode}. "
            "Common causes: the --signer-python interpreter is missing the signer's "
            "dependencies (boto3, json2xml, six, lxml, cryptography), a bad key/cert, "
            "or a KMS permission/region problem.",
            command=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    if not os.path.isfile(req.output_path):
        return SignResult(
            False,
            "signer reported success but no output file was produced at "
            f"{req.output_path}.",
            command=cmd,
            returncode=0,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    return SignResult(
        True,
        f"signed manifest written to {req.output_path}",
        command=cmd,
        returncode=0,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
