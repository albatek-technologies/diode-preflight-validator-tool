"""Generate a schema-valid CDS manifest from a package.

Produces an UNSIGNED manifest. Two output shapes:

* ``cdsmanifest``  - a bare <cdsm:CdsManifestAssertion> document, validating
  against cdsmanifest.xsd.
* ``tdf``          - the signed-manifest TDF structure with the assertion embedded
  and an EMPTY SignatureValue placeholder, validating structurally against
  cdsmanifest_tdf.xsd except for the (deliberately absent) real signature.

This tool intentionally does NOT sign. Signing requires private keys / KMS / CAC and
is the job of the SDK's ``pyManifestGeneratorSigner``. Sign the generated manifest
with that official signer before transfer.

Block hashes are computed with the exact algorithm in ``hashing`` (matching the SDK),
so a manifest generated here passes this package's own ``check`` command.
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from lxml import etree

from . import hashing

CDSM = "urn:us:gov:ic:cdsmanifest"
TDF = "urn:us:gov:ic:tdf"
NSMAP_CDSM = {"cdsm": CDSM}
NSMAP_TDF = {"tdf": TDF, "cdsm": CDSM}

ARCH_ENUM = {
    "i386", "i486", "i586", "i686", "x86_64", "amd64", "ia64", "armv6l", "armv7l",
    "sparc", "sparc64", "sparc64v", "ppc", "ppc64", "ppc64le", "s390", "s390x",
    "64-bit", "32-bit", "none", "noarch",
}


@dataclasses.dataclass
class VirusScanInput:
    vendor: str
    version: str
    signature_date: str  # xs:dateTime, e.g. 2026-04-24T09:00:00Z
    result: str  # pass|clean|Pass|Clean


@dataclasses.dataclass
class ManifestInputs:
    originator: str
    product: str
    payload_version: str
    arch: str
    des_version: str = "202005"
    cpe: Optional[str] = None
    routing: Optional[str] = None
    workflow_id: Optional[str] = None
    userkey: Optional[str] = None
    block_size_human: int = 128  # 128 | 256 | 512 (MiB)
    hash_type: str = "SHA256"
    virus_scans: list[VirusScanInput] = dataclasses.field(default_factory=list)
    include_vendor_checksum: bool = True  # emit SHA256 (and MD5/SHA512) of whole file


class GenerateError(Exception):
    pass


def _q(local: str) -> str:
    return f"{{{CDSM}}}{local}"


def _qt(local: str) -> str:
    return f"{{{TDF}}}{local}"


def _validate_inputs(inp: ManifestInputs) -> None:
    problems = []
    if inp.arch not in ARCH_ENUM:
        problems.append(f"arch {inp.arch!r} not in allowed enumeration")
    if inp.hash_type not in hashing.SUPPORTED_HASH_ALGORITHMS:
        problems.append(f"hash-type must be one of {hashing.SUPPORTED_HASH_ALGORITHMS}")
    if str(inp.block_size_human) not in hashing.BLOCK_SIZE_HUMAN_TO_BYTES:
        problems.append("block-size must be one of 128, 256, or 512 (MiB)")
    if not inp.virus_scans:
        problems.append("at least one virus scan entry is required by the schema")
    for vs in inp.virus_scans:
        if vs.result.lower() not in ("pass", "clean"):
            problems.append(f"virus scan result {vs.result!r} must be pass/clean")
    if problems:
        raise GenerateError("; ".join(problems))


def build_assertion_element(package_path: str, inp: ManifestInputs) -> etree._Element:
    """Build the <cdsm:CdsManifestAssertion> element (shared by both outputs)."""
    _validate_inputs(inp)

    from .pathsafe import sanitize_existing_file

    block_size = hashing.block_size_bytes(inp.block_size_human)
    safe_package = sanitize_existing_file(package_path, "package")
    with open(safe_package, "rb") as fh:
        hr = hashing.compute_block_hashes(fh, block_size, inp.hash_type)

    assertion = etree.Element(_q("CdsManifestAssertion"), nsmap=NSMAP_CDSM)
    assertion.set(_q("DESVersion"), inp.des_version)

    def add(parent, local, text=None):
        el = etree.SubElement(parent, _q(local))
        if text is not None:
            el.text = text
        return el

    # Order follows cdsmanifest.xsd's CdsAssertionType declaration.
    add(assertion, "Originator", inp.originator)
    add(assertion, "Product", inp.product)
    add(assertion, "PayloadVersion", inp.payload_version)
    if inp.cpe:
        add(assertion, "CPE", inp.cpe)
    add(assertion, "Arch", inp.arch)
    if inp.routing:
        add(assertion, "Routing", inp.routing)
    if inp.workflow_id:
        add(assertion, "WorkFlowid", inp.workflow_id)
    if inp.userkey:
        add(assertion, "Userkey", inp.userkey)

    hv = add(assertion, "HashVerification")
    hv.set(_q("blockSize"), str(hr.block_size))
    hv.set(_q("hashType"), hr.hash_type)
    hv.set(_q("totalBlocks"), str(hr.total_blocks))
    hv.set(_q("totalHash"), hr.total_hash)
    for b in sorted(hr.block_values):
        h = etree.SubElement(hv, _q("Hash"))
        h.set(_q("block"), str(b))
        h.set(_q("value"), hr.block_values[b])

    if inp.include_vendor_checksum:
        vc = add(assertion, "VendorChecksum")
        # schema order: MD5?, SHA256, SHA512?
        add(vc, "SHA256", hashing.file_checksum(package_path, "sha256"))

    vsl = add(assertion, "VirusScanList")
    for vs in inp.virus_scans:
        vse = etree.SubElement(vsl, _q("VirusScan"))
        etree.SubElement(vse, _q("ScanVendor")).text = vs.vendor
        etree.SubElement(vse, _q("ScanVersion")).text = vs.version
        etree.SubElement(vse, _q("SignatureDate")).text = vs.signature_date
        etree.SubElement(vse, _q("ScanResult")).text = vs.result

    return assertion


def generate_cdsmanifest(package_path: str, inp: ManifestInputs) -> bytes:
    """Return a bare CdsManifestAssertion document as pretty-printed XML bytes."""
    assertion = build_assertion_element(package_path, inp)
    return etree.tostring(
        assertion, pretty_print=True, xml_declaration=True, encoding="UTF-8"
    )


def generate_tdf(
    package_path: str,
    inp: ManifestInputs,
    payload_uri: str,
    signature_algorithm: str = "SHA256withRSA",
    media_type: Optional[str] = None,
    for_signing: bool = False,
) -> bytes:
    """Return an UNSIGNED TDF-wrapped manifest.

    By default the output carries a placeholder Binding with an empty
    SignatureValue, so a standalone unsigned manifest is self-documenting.

    When ``for_signing`` is True the Binding is OMITTED entirely: the SDK signer
    adds its own Binding to the Assertion, so emitting a placeholder would leave the
    signed result with two Bindings (the empty one first). Use this form as the
    signer's input.

    Either way the result is NOT valid for transfer until signed.
    """
    assertion = build_assertion_element(package_path, inp)

    tdo = etree.Element(_qt("TrustedDataObject"), nsmap=NSMAP_TDF)
    tdo.set(_qt("version"), inp.des_version)

    assertion_el = etree.SubElement(tdo, _qt("Assertion"))
    assertion_el.set(_qt("scope"), "PAYL")

    ss = etree.SubElement(assertion_el, _qt("StructuredStatement"))
    ss.append(assertion)

    if not for_signing:
        binding = etree.SubElement(assertion_el, _qt("Binding"))
        signer = etree.SubElement(binding, _qt("Signer"))
        signer.set(_qt("subject"), "UNSIGNED-PLACEHOLDER")
        signer.set(_qt("issuer"), "UNSIGNED-PLACEHOLDER")
        sigval = etree.SubElement(binding, _qt("SignatureValue"))
        sigval.set(_qt("signatureAlgorithm"), signature_algorithm)
        sigval.set(_qt("normalizationMethod"), "http://www.w3.org/2006/12/xml-c14n11")
        sigval.text = ""  # placeholder - the official signer fills this in

    rvp = etree.SubElement(tdo, _qt("ReferenceValuePayload"))
    rvp.set(_qt("uri"), payload_uri)
    if media_type:
        rvp.set(_qt("mediaType"), media_type)

    return etree.tostring(
        tdo, pretty_print=True, xml_declaration=True, encoding="UTF-8"
    )
