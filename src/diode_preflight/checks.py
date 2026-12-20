"""The preflight checks, run in order, producing a Report."""

from __future__ import annotations

import os
import re
from importlib import resources
from typing import Optional

from lxml import etree

from . import archive as archive_mod
from . import hashing
from .manifest import ManifestError, ParsedManifest, parse_manifest
from .policy import Policy
from .report import Report, Status

PASSING_SCAN_RESULTS = {"pass", "clean"}
SUPPORTED_SIG_ALGS = {
    "SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
    "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
}


def _xsd_path(name: str) -> str:
    return str(resources.files("diode_preflight.xsd").joinpath(name))


def _human_bytes(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} PiB"


def run_checks(
    manifest_path: str,
    package_path: str,
    policy: Policy,
    xsd_dir: Optional[str] = None,
    public_cert: Optional[str] = None,
    source_region: Optional[str] = None,
    destination_region: Optional[str] = None,
    verify_with: Optional[str] = None,
    verify_python: Optional[str] = None,
) -> Report:
    report = Report()

    # ---- Check 1: well-formed XML + parse -------------------------------
    try:
        manifest = parse_manifest(manifest_path)
        report.passed("01-xml-wellformed", "Manifest is well-formed XML")
    except ManifestError as exc:
        report.failed("01-xml-wellformed", "Manifest is well-formed XML", str(exc))
        return report  # nothing else can run

    kind = "signed TDF" if manifest.is_signed_tdf else "plain cdsmanifest"
    report.passed(
        "00-manifest-kind", "Manifest type detected", f"Parsed as {kind}.",
        is_signed_tdf=manifest.is_signed_tdf,
    )

    # ---- Check 2: XSD validation ----------------------------------------
    _check_xsd(report, manifest, manifest_path, xsd_dir)

    # ---- Check 3: required fields & constraints -------------------------
    _check_required_fields(report, manifest)

    # ---- Check 4: virus scan results ------------------------------------
    _check_virus_scans(report, manifest)

    # ---- Checks 5-7: package block hashes, total hash, block consistency -
    _check_package_hashes(report, manifest, package_path)

    # ---- Check 8: vendor checksums --------------------------------------
    _check_vendor_checksums(report, manifest, package_path)

    # ---- Check 9: signed TDF structural ---------------------------------
    _check_tdf_structure(report, manifest)

    # ---- Check 10: cryptographic signature (optional) -------------------
    _check_signature(report, manifest, manifest_path, public_cert, verify_with, verify_python)

    # ---- Check 11: archive structure & policy ---------------------------
    _check_archive(report, package_path, policy)

    # ---- Check 12: region sanity ----------------------------------------
    _check_regions(report, policy, source_region, destination_region)

    return report


def _check_xsd(report, manifest, manifest_path, xsd_dir):
    from .pathsafe import sanitize_path, UnsafePathError

    name = "cdsmanifest_tdf.xsd" if manifest.is_signed_tdf else "cdsmanifest.xsd"
    if xsd_dir:
        try:
            safe_dir = sanitize_path(xsd_dir, "xsd dir", must_exist=True)
        except UnsafePathError as exc:
            report.failed(
                "02-xsd", "Manifest validates against CDS XSD", str(exc)
            )
            return
        xsd_file = os.path.join(safe_dir, name)
        if not os.path.exists(xsd_file):
            report.failed(
                "02-xsd", "Manifest validates against CDS XSD",
                f"XSD not found in --xsd-dir: {xsd_file}",
            )
            return
    else:
        xsd_file = _xsd_path(name)

    try:
        schema_doc = etree.parse(xsd_file)
        schema = etree.XMLSchema(schema_doc)
    except etree.XMLSchemaParseError as exc:
        # tdf xsd imports cdsmanifest.xsd by relative schemaLocation; ensure both
        # live in the same dir. The bundled copies do.
        report.failed(
            "02-xsd", "Manifest validates against CDS XSD",
            f"could not load schema {name}: {exc}",
        )
        return

    doc = manifest.tree
    if schema.validate(doc):
        report.passed(
            "02-xsd", "Manifest validates against CDS XSD",
            f"Valid against {name}.",
        )
    else:
        errs = "; ".join(e.message for e in schema.error_log)
        report.failed(
            "02-xsd", "Manifest validates against CDS XSD",
            f"Schema validation failed ({name}): {errs}",
        )


def _check_required_fields(report, manifest: ParsedManifest):
    problems = []
    if not manifest.des_version:
        problems.append("DESVersion attribute missing")
    elif not re.fullmatch(r"[0-9]{6}(\.[0-9]{6})?(\-.{1,23})?", manifest.des_version):
        problems.append(f"DESVersion {manifest.des_version!r} does not match required pattern")

    def check_str(val, field, minlen, maxlen, pattern):
        if val is None:
            problems.append(f"{field} missing")
            return
        if not (minlen <= len(val) <= maxlen):
            problems.append(f"{field} length {len(val)} outside [{minlen},{maxlen}]")
        if pattern and not re.fullmatch(pattern, val):
            problems.append(f"{field} value {val!r} violates allowed character pattern")

    check_str(manifest.originator, "Originator", 1, 50, r"[a-zA-Z0-9\s_-]*")
    check_str(manifest.product, "Product", 1, 256, r"[a-zA-Z0-9\s_-]*")
    check_str(manifest.payload_version, "PayloadVersion", 1, 30, r"[a-zA-Z0-9\.-]*")

    arch_enum = {
        "i386", "i486", "i586", "i686", "x86_64", "amd64", "ia64", "armv6l",
        "armv7l", "sparc", "sparc64", "sparc64v", "ppc", "ppc64", "ppc64le",
        "s390", "s390x", "64-bit", "32-bit", "none", "noarch",
    }
    if manifest.arch is None:
        problems.append("Arch missing")
    elif manifest.arch not in arch_enum:
        problems.append(f"Arch {manifest.arch!r} not in allowed enumeration")

    if manifest.block_size is None or manifest.total_blocks is None or not manifest.total_hash:
        problems.append("HashVerification block incomplete (blockSize/totalBlocks/totalHash)")
    if not manifest.virus_scans:
        problems.append("VirusScanList has no VirusScan entries (at least one required)")

    if problems:
        report.failed(
            "03-required-fields", "Required fields present and within constraints",
            "; ".join(problems),
        )
    else:
        report.passed(
            "03-required-fields", "Required fields present and within constraints",
            f"Originator={manifest.originator!r}, Product={manifest.product!r}, "
            f"PayloadVersion={manifest.payload_version!r}, Arch={manifest.arch!r}, "
            f"DESVersion={manifest.des_version!r}.",
        )


def _check_virus_scans(report, manifest: ParsedManifest):
    if not manifest.virus_scans:
        report.failed(
            "04-virus-scan", "Virus scan results are passing",
            "No virus scan entries present.",
        )
        return
    bad = []
    for i, vs in enumerate(manifest.virus_scans, 1):
        res = (vs.result or "").strip()
        if res.lower() not in PASSING_SCAN_RESULTS:
            bad.append(f"scan #{i} ({vs.vendor}) result={res!r}")
    if bad:
        report.failed(
            "04-virus-scan", "Virus scan results are passing",
            "Non-passing scan result(s): " + "; ".join(bad),
        )
    else:
        vendors = ", ".join(f"{vs.vendor}/{vs.version}" for vs in manifest.virus_scans)
        report.passed(
            "04-virus-scan", "Virus scan results are passing",
            f"{len(manifest.virus_scans)} scan(s) all passing: {vendors}.",
        )


def _check_package_hashes(report, manifest: ParsedManifest, package_path: str):
    if not os.path.exists(package_path):
        report.failed(
            "05-block-hashes", "Package block hashes match manifest",
            f"Package file not found: {package_path}",
        )
        report.skipped("06-total-hash", "totalHash matches manifest", "package unavailable")
        report.skipped("07-block-consistency", "Block count/size consistent with file size", "package unavailable")
        return

    if manifest.block_size is None or manifest.hash_type is None:
        report.failed(
            "05-block-hashes", "Package block hashes match manifest",
            "Manifest HashVerification is missing blockSize or hashType.",
        )
        return

    if manifest.hash_type not in hashing.SUPPORTED_HASH_ALGORITHMS:
        report.failed(
            "05-block-hashes", "Package block hashes match manifest",
            f"Unsupported hashType {manifest.hash_type!r}.",
        )
        return

    try:
        from .pathsafe import sanitize_existing_file

        safe_package = sanitize_existing_file(package_path, "package")
        with open(safe_package, "rb") as fh:
            computed = hashing.compute_block_hashes(
                fh, manifest.block_size, manifest.hash_type
            )
    except (OSError, ValueError) as exc:
        report.failed(
            "05-block-hashes", "Package block hashes match manifest",
            f"could not hash package: {exc}",
        )
        return

    # Check 7: block count / size consistency
    file_size = os.path.getsize(package_path)
    import math
    expected_blocks = max(1, math.ceil(file_size / manifest.block_size)) if file_size else 0
    if computed.total_blocks != manifest.total_blocks:
        report.failed(
            "07-block-consistency", "Block count/size consistent with file size",
            f"Manifest totalBlocks={manifest.total_blocks} but the {_human_bytes(file_size)} "
            f"package produces {computed.total_blocks} blocks at blockSize="
            f"{_human_bytes(manifest.block_size)} (expected ~{expected_blocks}).",
            manifest_total_blocks=manifest.total_blocks,
            computed_total_blocks=computed.total_blocks,
            file_size=file_size,
        )
    else:
        report.passed(
            "07-block-consistency", "Block count/size consistent with file size",
            f"{computed.total_blocks} block(s) at {_human_bytes(manifest.block_size)} "
            f"for a {_human_bytes(file_size)} package.",
        )

    # Check 5: per-block hash values
    mismatches = []
    all_blocks = sorted(set(manifest.block_values) | set(computed.block_values))
    for b in all_blocks:
        mv = manifest.block_values.get(b)
        cv = computed.block_values.get(b)
        if mv != cv:
            mismatches.append(b)
    if mismatches:
        sample = ", ".join(str(b) for b in mismatches[:10])
        report.failed(
            "05-block-hashes", "Package block hashes match manifest",
            f"{len(mismatches)} block hash mismatch(es). First blocks: {sample}"
            + ("..." if len(mismatches) > 10 else "")
            + " — the package does not match the manifest.",
            mismatched_blocks=mismatches[:50],
        )
    else:
        report.passed(
            "05-block-hashes", "Package block hashes match manifest",
            f"All {computed.total_blocks} block hash(es) match ({manifest.hash_type}).",
        )

    # Check 6: total hash
    if manifest.total_hash and computed.total_hash:
        if manifest.total_hash.lower() == computed.total_hash.lower():
            report.passed(
                "06-total-hash", "totalHash matches manifest",
                "Recomputed hash-of-hashes matches the manifest totalHash.",
            )
        else:
            report.failed(
                "06-total-hash", "totalHash matches manifest",
                f"totalHash mismatch: manifest={manifest.total_hash} "
                f"computed={computed.total_hash}.",
            )
    else:
        report.failed(
            "06-total-hash", "totalHash matches manifest",
            "Manifest totalHash missing.",
        )


def _check_vendor_checksums(report, manifest: ParsedManifest, package_path: str):
    vc = manifest.vendor_checksum
    if vc is None:
        report.skipped(
            "08-vendor-checksum", "Vendor checksums match package",
            "No VendorChecksum block in manifest (optional).",
        )
        return
    if not os.path.exists(package_path):
        report.skipped(
            "08-vendor-checksum", "Vendor checksums match package",
            "Package file unavailable.",
        )
        return

    problems = []
    checked = []
    for algo, declared in (("sha256", vc.sha256), ("md5", vc.md5), ("sha512", vc.sha512)):
        if not declared:
            continue
        actual = hashing.file_checksum(package_path, algo)
        checked.append(algo.upper())
        if actual.lower() != declared.lower():
            problems.append(f"{algo.upper()} mismatch (manifest {declared} != file {actual})")

    if vc.sha256 is None:
        problems.append("SHA256 is required in VendorChecksum but is missing")

    if problems:
        report.failed(
            "08-vendor-checksum", "Vendor checksums match package",
            "; ".join(problems),
        )
    elif checked:
        report.passed(
            "08-vendor-checksum", "Vendor checksums match package",
            f"{', '.join(checked)} vendor checksum(s) match the package.",
        )
    else:
        report.skipped(
            "08-vendor-checksum", "Vendor checksums match package",
            "VendorChecksum block present but empty.",
        )


def _check_tdf_structure(report, manifest: ParsedManifest):
    if not manifest.is_signed_tdf:
        report.skipped(
            "09-tdf-structure", "Signed TDF structure valid",
            "Manifest is a plain (unsigned) cdsmanifest. A signed TDF is required "
            "for Software Artifacts transfer; sign it before transfer.",
        )
        return
    problems = []
    if not manifest.signer_subject:
        problems.append("Signer subject missing")
    if not manifest.signer_issuer:
        problems.append("Signer issuer missing")
    if not manifest.signature_value:
        problems.append("SignatureValue is empty")
    if not manifest.signature_algorithm:
        problems.append("signatureAlgorithm missing")
    elif manifest.signature_algorithm not in SUPPORTED_SIG_ALGS:
        problems.append(f"signatureAlgorithm {manifest.signature_algorithm!r} unsupported")
    if not manifest.normalization_method:
        problems.append("normalizationMethod missing")

    if problems:
        report.failed(
            "09-tdf-structure", "Signed TDF structure valid", "; ".join(problems),
        )
    else:
        report.passed(
            "09-tdf-structure", "Signed TDF structure valid",
            f"Signer subject={manifest.signer_subject!r}, "
            f"algorithm={manifest.signature_algorithm}, signature present.",
        )


def _check_signature(
    report,
    manifest: ParsedManifest,
    manifest_path: str,
    public_cert: Optional[str],
    verify_with: Optional[str] = None,
    verify_python: Optional[str] = None,
):
    import sys as _sys

    if public_cert is None:
        report.skipped(
            "10-signature", "Cryptographic signature verification",
            "No --public-cert supplied; skipping crypto verification "
            "(structural check 09 still applies).",
        )
        return
    if not manifest.is_signed_tdf or not manifest.signature_value:
        report.failed(
            "10-signature", "Cryptographic signature verification",
            "Manifest is not a signed TDF with a signature value.",
        )
        return

    # Preferred: delegate to the SDK's own validator (authoritative). This avoids
    # reproducing the SDK's non-standard namespace-stripped canonicalization, which
    # is brittle to replicate and risks false negatives.
    if verify_with:
        from .signature import verify_signature_with_sdk

        res = verify_signature_with_sdk(
            manifest_path,
            public_cert,
            signer_path=verify_with,
            python_exe=verify_python or _sys.executable,
        )
        if res.verified:
            report.passed("10-signature", "Cryptographic signature verification", res.detail)
        else:
            report.failed("10-signature", "Cryptographic signature verification", res.detail)
        return

    # Fallback: in-process best-effort. Clearly labeled, because the SDK signs a
    # non-standard canonical form; a FAIL here may be a false negative for manifests
    # produced by the official signer. Use --verify-with for an authoritative result.
    from .signature import verify_signature

    res = verify_signature(
        manifest.tree, public_cert, manifest.signature_algorithm, manifest.signature_value
    )
    if res.verified:
        report.passed("10-signature", "Cryptographic signature verification", res.detail)
    else:
        report.warned(
            "10-signature", "Cryptographic signature verification",
            res.detail
            + " NOTE: in-process verification could not confirm the signature. The "
            "SDK signer uses a non-standard canonical form; for an authoritative "
            "result pass --verify-with <generator-signer-cli path> --verify-python "
            "<interpreter with SDK deps>.",
        )


def _check_archive(report, package_path: str, policy: Policy):
    ap = policy.archive
    if not os.path.exists(package_path):
        report.skipped(
            "11-archive-structure", "Archive structure within policy",
            "Package file unavailable.",
        )
        return

    an = archive_mod.analyze(package_path, ap.flag_extensions)
    if an.error:
        # Not an archive (could be a single DLL or binary). Report, don't fail.
        report.warned(
            "11-archive-structure", "Archive structure within policy",
            f"Package is not a zip/tar archive ({an.error}). "
            "Structure checks apply only to archives; single-file payloads skip them.",
        )
        return

    data = {
        "kind": an.kind,
        "entry_count": an.entry_count,
        "file_count": an.file_count,
        "dir_count": an.dir_count,
        "max_depth": an.max_depth,
        "max_depth_with_nesting": an.max_depth_with_nesting,
        "total_uncompressed": an.total_uncompressed,
        "largest_entry": an.largest_entry,
        "nested_archives": an.nested_archives,
        "is_container_image": an.is_container_image,
        "container_image_kind": an.container_image_kind,
        "dotnet_assemblies": an.dotnet_assemblies[:50],
    }

    # Advisory threshold evaluation -> WARN (FAIL only under --strict, handled by exit code)
    warnings = []
    if an.max_depth > ap.max_directory_depth:
        warnings.append(
            f"directory depth {an.max_depth} exceeds advisory limit {ap.max_directory_depth}"
        )
    if an.entry_count > ap.max_entry_count:
        warnings.append(
            f"entry count {an.entry_count} exceeds advisory limit {ap.max_entry_count}"
        )
    if an.total_uncompressed > ap.max_uncompressed_bytes:
        warnings.append(
            f"uncompressed size {_human_bytes(an.total_uncompressed)} exceeds advisory "
            f"limit {_human_bytes(ap.max_uncompressed_bytes)}"
        )
    if an.largest_entry > ap.max_single_entry_bytes:
        warnings.append(
            f"largest entry {_human_bytes(an.largest_entry)} exceeds advisory limit "
            f"{_human_bytes(ap.max_single_entry_bytes)}"
        )
    if an.kind == "zip" and an.total_compressed > 0:
        ratio = an.total_uncompressed / an.total_compressed
        if ratio > ap.max_compression_ratio:
            warnings.append(
                f"compression ratio {ratio:.0f}:1 exceeds advisory limit "
                f"{ap.max_compression_ratio}:1 (possible zip bomb)"
            )

    # Nested-archive policy handling
    nesting_note = ""
    if an.nested_archives:
        n = len(an.nested_archives)
        if ap.nested_archive_policy == "report":
            nesting_note = (
                f" {n} nested archive(s) detected; depth with nesting ~"
                f"{an.max_depth_with_nesting}."
            )
        elif ap.nested_archive_policy == "recurse":
            warnings.append(
                f"{n} nested archive(s) present; 'recurse' policy requires manual "
                "recursion into them (not expanded here)."
            )
        # 'leaf' -> treat as single entries, no extra note

    # allowed_extensions advisory
    if ap.allowed_extensions:
        allowset = {e.lower() for e in ap.allowed_extensions}
        unexpected = sorted(
            {
                archive_mod._ext(name)
                for name in (an.nested_archives + an.dotnet_assemblies)
            }
            - allowset
        )
        # (full per-entry extension scan would require re-walking; nested+dotnet is a useful subset)

    detail = (
        f"{an.kind} archive: {an.file_count} file(s), {an.dir_count} dir(s), "
        f"max depth {an.max_depth}, {_human_bytes(an.total_uncompressed)} uncompressed, "
        f"largest entry {_human_bytes(an.largest_entry)}."
    )
    if an.is_container_image:
        detail += f" Detected {an.container_image_kind} container image tarball."
    if an.dotnet_assemblies:
        detail += f" {len(an.dotnet_assemblies)} .NET/binary assembly file(s) present."
    detail += nesting_note

    if warnings:
        report.warned(
            "11-archive-structure", "Archive structure within policy",
            detail + " ADVISORY: " + "; ".join(warnings)
            + " (advisory thresholds are NOT official Diode limits; set real values in "
            "policy.yaml and use --strict to enforce).",
            **data,
        )
    else:
        report.passed(
            "11-archive-structure", "Archive structure within policy",
            detail + " Within advisory thresholds.",
            **data,
        )

    # Separate informational flags for reviewer attention (always WARN-level info).
    if an.flagged_entries:
        summary = ", ".join(
            f"{ext} x{len(names)}" for ext, names in sorted(an.flagged_entries.items())
        )
        report.warned(
            "11b-flagged-content", "Flagged executable/binary content present",
            f"Package contains executable/binary types a reviewer should note: {summary}. "
            "This is expected for Software Artifacts (CDS cannot filter them) and is "
            "informational, not a failure.",
            flagged=an.flagged_entries,
        )


def _check_regions(report, policy: Policy, source_region, destination_region):
    if not source_region and not destination_region:
        report.skipped(
            "12-regions", "Transfer regions supported",
            "No --source-region/--destination-region supplied; skipping region check.",
        )
        return
    problems = []
    if source_region and source_region not in policy.regions.allowed_source_regions:
        problems.append(
            f"source region {source_region!r} not in supported set "
            f"{policy.regions.allowed_source_regions}"
        )
    if (
        destination_region
        and destination_region not in policy.regions.allowed_destination_regions
    ):
        problems.append(
            f"destination region {destination_region!r} not in supported set "
            f"{policy.regions.allowed_destination_regions}"
        )
    if problems:
        report.failed("12-regions", "Transfer regions supported", "; ".join(problems))
    else:
        report.passed(
            "12-regions", "Transfer regions supported",
            f"source={source_region or '-'} destination={destination_region or '-'}.",
        )
