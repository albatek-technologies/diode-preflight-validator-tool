"""Parse Diode CDS manifests (plain cdsmanifest or signed TDF wrapper)."""

from __future__ import annotations

import dataclasses
from typing import Optional

from lxml import etree

NS = {
    "tdf": "urn:us:gov:ic:tdf",
    "cdsm": "urn:us:gov:ic:cdsmanifest",
}


@dataclasses.dataclass
class VirusScan:
    vendor: Optional[str]
    version: Optional[str]
    signature_date: Optional[str]
    result: Optional[str]


@dataclasses.dataclass
class VendorChecksum:
    md5: Optional[str] = None
    sha256: Optional[str] = None
    sha512: Optional[str] = None


@dataclasses.dataclass
class ParsedManifest:
    is_signed_tdf: bool
    des_version: Optional[str]
    originator: Optional[str]
    product: Optional[str]
    payload_version: Optional[str]
    cpe: Optional[str]
    arch: Optional[str]
    routing: Optional[str]
    # HashVerification
    block_size: Optional[int]
    hash_type: Optional[str]
    total_blocks: Optional[int]
    total_hash: Optional[str]
    block_values: dict[int, str]
    # VendorChecksum
    vendor_checksum: Optional[VendorChecksum]
    # VirusScanList
    virus_scans: list[VirusScan]
    # Signed TDF structural info (None if plain)
    signer_subject: Optional[str] = None
    signer_issuer: Optional[str] = None
    signature_algorithm: Optional[str] = None
    signature_value: Optional[str] = None
    normalization_method: Optional[str] = None
    payload_uri: Optional[str] = None
    # raw tree for downstream use
    tree: Optional[etree._ElementTree] = None


class ManifestError(Exception):
    pass


def _text(el) -> Optional[str]:
    return el.text if el is not None else None


def parse_manifest(path: str) -> ParsedManifest:
    """Parse a manifest file. Raises ManifestError on non-well-formed XML."""
    from .pathsafe import sanitize_existing_file, UnsafePathError

    try:
        safe_path = sanitize_existing_file(path, "manifest")
    except UnsafePathError as exc:
        raise ManifestError(str(exc)) from exc
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, remove_comments=True
    )
    try:
        tree = etree.parse(safe_path, parser)
    except etree.XMLSyntaxError as exc:
        raise ManifestError(f"XML is not well-formed: {exc}") from exc

    root = tree.getroot()
    qname = etree.QName(root)
    is_signed = qname.localname == "TrustedDataObject"

    # Locate the CdsManifestAssertion regardless of wrapper.
    assertion = tree.find(".//cdsm:CdsManifestAssertion", NS)
    if assertion is None:
        # A plain manifest's root *is* CdsManifestAssertion.
        if qname.localname == "CdsManifestAssertion":
            assertion = root
        else:
            raise ManifestError(
                "No CdsManifestAssertion element found; not a recognizable CDS manifest."
            )

    def a_find(rel: str):
        return assertion.find(rel, NS)

    des_version = assertion.get("{urn:us:gov:ic:cdsmanifest}DESVersion")

    hv = a_find("cdsm:HashVerification")
    block_size = hash_type = total_blocks = total_hash = None
    block_values: dict[int, str] = {}
    if hv is not None:
        def hv_attr(name: str):
            return hv.get("{urn:us:gov:ic:cdsmanifest}" + name)

        bs = hv_attr("blockSize")
        block_size = int(bs) if bs is not None else None
        hash_type = hv_attr("hashType")
        tb = hv_attr("totalBlocks")
        total_blocks = int(tb) if tb is not None else None
        total_hash = hv_attr("totalHash")
        for h in hv.findall("cdsm:Hash", NS):
            blk = h.get("{urn:us:gov:ic:cdsmanifest}block")
            val = h.get("{urn:us:gov:ic:cdsmanifest}value")
            if blk is not None and val is not None:
                block_values[int(blk)] = val

    vc_el = a_find("cdsm:VendorChecksum")
    vendor_checksum = None
    if vc_el is not None:
        vendor_checksum = VendorChecksum(
            md5=_text(vc_el.find("cdsm:MD5", NS)),
            sha256=_text(vc_el.find("cdsm:SHA256", NS)),
            sha512=_text(vc_el.find("cdsm:SHA512", NS)),
        )

    virus_scans: list[VirusScan] = []
    vsl = a_find("cdsm:VirusScanList")
    if vsl is not None:
        for vs in vsl.findall("cdsm:VirusScan", NS):
            virus_scans.append(
                VirusScan(
                    vendor=_text(vs.find("cdsm:ScanVendor", NS)),
                    version=_text(vs.find("cdsm:ScanVersion", NS)),
                    signature_date=_text(vs.find("cdsm:SignatureDate", NS)),
                    result=_text(vs.find("cdsm:ScanResult", NS)),
                )
            )

    # Signed TDF structural fields
    signer_subject = signer_issuer = sig_alg = sig_val = norm = payload_uri = None
    if is_signed:
        # A TDF may carry up to 5 Bindings (xsd). Prefer the Binding whose
        # SignatureValue is non-empty (the real signature); fall back to the first.
        bindings = tree.findall(".//tdf:Assertion/tdf:Binding", NS)
        chosen = None
        for b in bindings:
            sv = b.find("tdf:SignatureValue", NS)
            if sv is not None and (sv.text or "").strip():
                chosen = b
                break
        if chosen is None and bindings:
            chosen = bindings[0]
        if chosen is not None:
            signer = chosen.find("tdf:Signer", NS)
            if signer is not None:
                signer_subject = signer.get("{urn:us:gov:ic:tdf}subject")
                signer_issuer = signer.get("{urn:us:gov:ic:tdf}issuer")
            sigval_el = chosen.find("tdf:SignatureValue", NS)
            if sigval_el is not None:
                sig_alg = sigval_el.get("{urn:us:gov:ic:tdf}signatureAlgorithm")
                norm = sigval_el.get("{urn:us:gov:ic:tdf}normalizationMethod")
                sig_val = (sigval_el.text or "").strip() or None
        rvp = tree.find(".//tdf:ReferenceValuePayload", NS)
        if rvp is not None:
            payload_uri = rvp.get("{urn:us:gov:ic:tdf}uri")

    return ParsedManifest(
        is_signed_tdf=is_signed,
        des_version=des_version,
        originator=_text(a_find("cdsm:Originator")),
        product=_text(a_find("cdsm:Product")),
        payload_version=_text(a_find("cdsm:PayloadVersion")),
        cpe=_text(a_find("cdsm:CPE")),
        arch=_text(a_find("cdsm:Arch")),
        routing=_text(a_find("cdsm:Routing")),
        block_size=block_size,
        hash_type=hash_type,
        total_blocks=total_blocks,
        total_hash=total_hash,
        block_values=block_values,
        vendor_checksum=vendor_checksum,
        virus_scans=virus_scans,
        signer_subject=signer_subject,
        signer_issuer=signer_issuer,
        signature_algorithm=sig_alg,
        signature_value=sig_val,
        normalization_method=norm,
        payload_uri=payload_uri,
        tree=tree,
    )
