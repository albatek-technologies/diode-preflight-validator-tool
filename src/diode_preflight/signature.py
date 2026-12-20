"""Optional cryptographic signature verification for signed TDF manifests.

Structural validation (presence/shape of Signer + SignatureValue) lives in the
checks module and needs no crypto library. Full verification -- confirming the
signature bytes actually validate against a supplied public certificate/key -- is
done here and requires the ``cryptography`` package.

The signed bytes are the canonicalized (c14n11) StructuredStatement subtree, matching
the SDK signer's normalizationMethod http://www.w3.org/2006/12/xml-c14n11.
"""

from __future__ import annotations

import base64
import dataclasses
from typing import Optional

from lxml import etree

from .manifest import NS

_ALGO_MAP = {
    # signatureAlgorithm -> (hash name, scheme)
    "SHA256withRSA": ("sha256", "rsa"),
    "SHA384withRSA": ("sha384", "rsa"),
    "SHA512withRSA": ("sha512", "rsa"),
    "SHA256withECDSA": ("sha256", "ecdsa"),
    "SHA384withECDSA": ("sha384", "ecdsa"),
    "SHA512withECDSA": ("sha512", "ecdsa"),
}


@dataclasses.dataclass
class SignatureVerifyResult:
    verified: bool
    detail: str


def verify_signature_with_sdk(
    manifest_path: str,
    public_cert_path: str,
    signer_path: str,
    python_exe: str,
    region: str = "us-east-1",
) -> SignatureVerifyResult:
    """Delegate signature verification to the SDK's own validateManifest.py.

    This is the authoritative check: it uses the exact same (non-standard)
    canonicalization the signer used, so it avoids the false-negative risk of
    reproducing that normalization independently. Requires the signer's Python
    environment (``python_exe``) to have the SDK dependencies installed.
    """
    import os
    import re
    import shutil
    import subprocess

    from .pathsafe import sanitize_existing_file, sanitize_path, UnsafePathError

    _REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")

    # Validate/launder every externally-influenced input before it reaches the
    # subprocess (argument-injection + path-traversal guard).
    try:
        safe_signer = sanitize_path(signer_path, "signer path", must_exist=True)
        safe_manifest = sanitize_existing_file(manifest_path, "manifest")
        safe_cert = sanitize_existing_file(public_cert_path, "public cert")
    except UnsafePathError as exc:
        return SignatureVerifyResult(False, str(exc))
    if not _REGION_RE.match(region or ""):
        return SignatureVerifyResult(False, f"invalid region: {region!r}")
    safe_region = "".join(ch for ch in region)  # launder the validated value

    # Validate the interpreter is a real executable and launder via PATH lookup.
    py_laundered = sanitize_existing_file(python_exe, "signer python interpreter")
    if not os.access(py_laundered, os.X_OK):
        return SignatureVerifyResult(
            False, f"signer python interpreter is not executable: {python_exe!r}"
        )
    safe_python = shutil.which(
        os.path.basename(py_laundered), path=os.path.dirname(py_laundered)
    )
    if not safe_python:
        return SignatureVerifyResult(
            False, f"signer python interpreter not found: {python_exe!r}"
        )

    # Locate validateManifest.py under the (laundered) signer path.
    candidates = [
        os.path.join(safe_signer, "cli", "validateManifest.py"),
        os.path.join(safe_signer, "validateManifest.py"),
        os.path.join(safe_signer, "generator-signer-cli", "cli", "validateManifest.py"),
    ]
    script = next((c for c in candidates if os.path.isfile(c)), None)
    if script is None:
        return SignatureVerifyResult(
            False,
            "could not find validateManifest.py under the --sign-with path for SDK "
            "signature verification.",
        )
    cmd = [
        safe_python, script, "-m", safe_manifest, "-c", safe_cert,
        "-t", "signature", "-r", safe_region, "-s",
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, cwd=os.path.dirname(script), timeout=600
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return SignatureVerifyResult(False, f"could not run SDK validator: {exc}")
    if proc.returncode == 0:
        return SignatureVerifyResult(
            True, "signature verified by the SDK validateManifest.py (authoritative)."
        )
    return SignatureVerifyResult(
        False,
        f"SDK validateManifest.py reported the signature invalid (exit "
        f"{proc.returncode}). {proc.stderr.strip()[:300]}",
    )


def verify_signature(
    tree: etree._ElementTree,
    public_cert_path: str,
    signature_algorithm: str,
    signature_value_b64: str,
) -> SignatureVerifyResult:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
        from cryptography.exceptions import InvalidSignature
        from cryptography import x509
    except ImportError:
        return SignatureVerifyResult(
            False,
            "cryptography package not installed; install with "
            "`pip install diode-preflight[crypto]` to enable signature verification.",
        )

    if signature_algorithm not in _ALGO_MAP:
        return SignatureVerifyResult(
            False, f"unsupported signatureAlgorithm {signature_algorithm!r}"
        )
    hash_name, scheme = _ALGO_MAP[signature_algorithm]
    hash_cls = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[
        hash_name
    ]

    # Load the public key from a PEM cert or a bare PEM public key.
    from .pathsafe import sanitize_existing_file, UnsafePathError

    try:
        safe_cert = sanitize_existing_file(public_cert_path, "public cert")
        with open(safe_cert, "rb") as fh:
            raw = fh.read()
        try:
            cert = x509.load_pem_x509_certificate(raw)
            pubkey = cert.public_key()
        except ValueError:
            pubkey = serialization.load_pem_public_key(raw)
    except (OSError, ValueError) as exc:
        return SignatureVerifyResult(False, f"could not load public cert/key: {exc}")

    # The SDK signer signs the concatenation of the c14n StructuredStatement and
    # the c14n ReferenceValuePayload (see AwsCdsManifest.__signit). Reproduce that.
    ss = tree.find(".//tdf:Assertion/tdf:StructuredStatement", NS)
    if ss is None:
        return SignatureVerifyResult(False, "StructuredStatement not found for signing")
    rvp = tree.find(".//tdf:ReferenceValuePayload", NS)
    try:
        signed_bytes = etree.tostring(ss, method="c14n", exclusive=False)
        if rvp is not None:
            signed_bytes += etree.tostring(rvp, method="c14n", exclusive=False)
    except Exception as exc:  # pragma: no cover - lxml c14n edge cases
        return SignatureVerifyResult(False, f"canonicalization failed: {exc}")

    # The SDK signer stores the signature as a hex string (binascii.b2a_hex). Some
    # other producers may use base64. Try hex first, then base64.
    import binascii

    sig_text = signature_value_b64.strip()
    signature = None
    try:
        signature = binascii.a2b_hex(sig_text)
    except (binascii.Error, ValueError):
        signature = None
    if signature is None:
        try:
            signature = base64.b64decode(sig_text)
        except Exception as exc:
            return SignatureVerifyResult(
                False, f"signature is neither valid hex nor base64: {exc}"
            )

    try:
        if scheme == "rsa":
            # SDK signs with PSS(MGF1(SHA256), salt_length=32).
            pubkey.verify(
                signature,
                signed_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hash_cls(),
            )
        else:  # ecdsa
            pubkey.verify(signature, signed_bytes, ec.ECDSA(hash_cls()))
        return SignatureVerifyResult(True, "signature verified against supplied key")
    except InvalidSignature:
        return SignatureVerifyResult(
            False,
            "signature did NOT verify. Note: the exact signed-bytes canonicalization "
            "must match the signer; if the manifest was produced by a non-default "
            "normalization this check can report a false negative.",
        )
    except Exception as exc:
        return SignatureVerifyResult(False, f"verification error: {exc}")
