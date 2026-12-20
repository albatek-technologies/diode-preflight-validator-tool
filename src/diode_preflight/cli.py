"""Command-line interface for diode-preflight."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional

from . import __version__
from .checks import run_checks
from .generate import (
    GenerateError,
    ManifestInputs,
    VirusScanInput,
    generate_cdsmanifest,
    generate_tdf,
)
from .policy import load_policy
from .report import Status

_STATUS_GLYPH = {
    Status.PASS: "PASS",
    Status.FAIL: "FAIL",
    Status.WARN: "WARN",
    Status.SKIP: "SKIP",
}

# ANSI colors, disabled when not a tty.
_COLOR = {
    Status.PASS: "\033[32m",
    Status.FAIL: "\033[31m",
    Status.WARN: "\033[33m",
    Status.SKIP: "\033[90m",
}
_RESET = "\033[0m"


def _render_text(report, strict: bool, use_color: bool) -> str:
    lines = []
    lines.append("AWS Diode Software Artifacts preflight")
    lines.append("=" * 60)
    for r in report.results:
        glyph = _STATUS_GLYPH[r.status]
        if use_color:
            glyph = f"{_COLOR[r.status]}{glyph}{_RESET}"
        lines.append(f"[{glyph}] {r.check_id}  {r.title}")
        if r.detail:
            for i, chunk in enumerate(_wrap(r.detail, 72)):
                lines.append(f"        {chunk}")
    lines.append("-" * 60)
    c = report.counts()
    lines.append(
        f"Summary: {c['PASS']} pass, {c['FAIL']} fail, {c['WARN']} warn, {c['SKIP']} skip"
    )
    overall = "FAIL" if report.exit_code(strict) else "PASS"
    if use_color:
        col = _COLOR[Status.FAIL] if overall == "FAIL" else _COLOR[Status.PASS]
        overall = f"{col}{overall}{_RESET}"
    lines.append(f"Overall: {overall}" + (" (strict)" if strict else ""))
    return "\n".join(lines)


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    out, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width and cur:
            out.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        out.append(cur)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="diode-preflight",
        description="Preflight validator for AWS Diode Software Artifacts transfers.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    chk = sub.add_parser("check", help="Run preflight checks on a manifest + package.")
    chk.add_argument("--manifest", required=True, help="Path to the CDS manifest XML.")
    chk.add_argument("--package", required=True, help="Path to the package file.")
    chk.add_argument(
        "--xsd-dir",
        help="Directory containing cdsmanifest.xsd / cdsmanifest_tdf.xsd "
        "(defaults to the bundled copies).",
    )
    chk.add_argument("--policy", help="Path to a policy.yaml (defaults to built-in).")
    chk.add_argument(
        "--public-cert",
        help="PEM public cert/key to verify the TDF signature cryptographically.",
    )
    chk.add_argument(
        "--verify-with",
        metavar="PATH",
        help="Path to the extracted generator-signer-cli directory. When set, "
        "signature verification is delegated to the SDK's own validateManifest.py "
        "(authoritative), avoiding the false-negative risk of reproducing the SDK's "
        "non-standard canonicalization in-process.",
    )
    chk.add_argument(
        "--verify-python",
        metavar="EXE",
        help="Python interpreter with the SDK signer deps (for --verify-with).",
    )
    chk.add_argument("--source-region", help="Planned source (low-side) region.")
    chk.add_argument("--destination-region", help="Planned destination (high-side) region.")
    chk.add_argument("--json", action="store_true", help="Emit JSON instead of text.")
    chk.add_argument(
        "--strict",
        action="store_true",
        help="Treat advisory WARNs (e.g. archive depth) as failures.",
    )
    chk.add_argument("--no-color", action="store_true", help="Disable colored output.")

    # ---- generate ------------------------------------------------------
    gen = sub.add_parser(
        "generate",
        help="Generate an UNSIGNED CDS manifest from a package (sign it with the "
        "official SDK signer before transfer).",
    )
    gen.add_argument("--package", required=True, help="Path to the package file.")
    gen.add_argument(
        "--out", help="Output manifest path (default: stdout)."
    )
    gen.add_argument(
        "--format",
        choices=["cdsmanifest", "tdf"],
        default="cdsmanifest",
        help="Bare cdsmanifest assertion, or the TDF wrapper with an empty "
        "signature placeholder for the signer (default: cdsmanifest).",
    )
    gen.add_argument("--originator", required=True, help="Originator (vendor) name.")
    gen.add_argument("--product", required=True, help="Product name.")
    gen.add_argument("--payload-version", required=True, help="Payload version string.")
    gen.add_argument(
        "--arch",
        required=True,
        help="Architecture (e.g. x86_64, amd64, 64-bit, noarch, none).",
    )
    gen.add_argument("--des-version", default="202005", help="DESVersion (default 202005).")
    gen.add_argument("--cpe", help="Optional CPE string.")
    gen.add_argument("--routing", help="Optional routing string.")
    gen.add_argument("--workflow-id", help="Optional WorkFlowid.")
    gen.add_argument("--userkey", help="Optional Userkey.")
    gen.add_argument(
        "--block-size",
        type=int,
        choices=[128, 256, 512],
        default=128,
        help="Hash block size in MiB (default 128).",
    )
    gen.add_argument(
        "--hash-type",
        choices=["SHA256", "SHA384", "SHA512"],
        default="SHA256",
        help="Block hash algorithm (default SHA256).",
    )
    gen.add_argument(
        "--no-vendor-checksum",
        action="store_true",
        help="Do not emit a VendorChecksum (SHA256 of the whole file).",
    )
    gen.add_argument(
        "--virus-scan",
        action="append",
        default=[],
        metavar="vendor,version,date,result",
        help="A virus scan entry as comma-separated "
        "vendor,version,signature_date,result (result = pass|clean). "
        "Repeatable. At least one scan entry is required, from this flag or "
        "--scan-with-clamav.",
    )
    gen.add_argument(
        "--scan-with-clamav",
        action="store_true",
        help="Run clamscan on the package and record a REAL ClamAV virus-scan entry "
        "(vendor=ClamAV, version=engine-sigdb from the installed ClamAV, date=scan "
        "time, result=clean). Fails if the package is not clean or clamscan errors. "
        "Always reflects the currently installed/updated ClamAV version.",
    )
    gen.add_argument(
        "--clamscan-path",
        help="Path to the clamscan binary (default: found on PATH).",
    )
    gen.add_argument(
        "--clamav-database",
        help="Path to a ClamAV database directory/file (passed as --database).",
    )
    gen.add_argument(
        "--payload-uri",
        help="ReferenceValuePayload uri for --format tdf (default: package filename).",
    )
    gen.add_argument("--media-type", help="Optional mediaType for --format tdf.")
    gen.add_argument(
        "--signature-algorithm",
        default="SHA256withRSA",
        help="signatureAlgorithm placeholder for --format tdf (default SHA256withRSA).",
    )

    # ---- signing hook (shells out to the SDK's pyManifestGeneratorSigner) ----
    sign_grp = gen.add_argument_group(
        "signing (optional)",
        "Produce a fully signed manifest in one step by shelling out to the SDK's "
        "official pyManifestGeneratorSigner. Forces --format tdf.",
    )
    sign_grp.add_argument(
        "--sign-with",
        metavar="PATH",
        help="Path to the extracted generator-signer-cli directory (or a signer "
        "script). Enables signing.",
    )
    sign_grp.add_argument(
        "--signer-method",
        choices=["priv-pub", "kms"],
        default="priv-pub",
        help="Which signer to invoke (default priv-pub).",
    )
    sign_grp.add_argument(
        "--signer-python",
        metavar="EXE",
        help="Python interpreter that has the signer's dependencies installed "
        "(boto3, json2xml, six, lxml, cryptography). Defaults to this tool's "
        "interpreter, which usually will NOT have them.",
    )
    sign_grp.add_argument("--signer-region", default="us-east-1", help="AWS region for the signer (default us-east-1).")
    sign_grp.add_argument("--private-key", help="priv-pub: private key PEM path.")
    sign_grp.add_argument("--public-cert-sign", dest="public_cert_sign", help="priv-pub: public cert PEM path.")
    sign_grp.add_argument("--passphrase", help="priv-pub: private key passphrase (optional).")
    sign_grp.add_argument("--kms-arn", help="kms: KMS key ARN.")
    sign_grp.add_argument("--signer-issuer", help="kms: issuer string for the signature block.")
    sign_grp.add_argument("--signer-subject", help="kms: subject string for the signature block.")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "check":
        try:
            policy = load_policy(args.policy)
        except (FileNotFoundError, Exception) as exc:  # noqa: BLE001
            print(f"error loading policy: {exc}", file=sys.stderr)
            return 2

        report = run_checks(
            manifest_path=args.manifest,
            package_path=args.package,
            policy=policy,
            xsd_dir=args.xsd_dir,
            public_cert=args.public_cert,
            source_region=args.source_region,
            destination_region=args.destination_region,
            verify_with=args.verify_with,
            verify_python=args.verify_python,
        )

        if args.json:
            print(report.to_json(strict=args.strict))
        else:
            use_color = sys.stdout.isatty() and not args.no_color
            print(_render_text(report, args.strict, use_color))

        return report.exit_code(strict=args.strict)

    if args.command == "generate":
        return _run_generate(args)

    return 2


def _parse_virus_scan(spec: str) -> VirusScanInput:
    parts = [p.strip() for p in spec.split(",")]
    if len(parts) != 4:
        raise ValueError(
            f"--virus-scan must be vendor,version,date,result; got {spec!r}"
        )
    vendor, version, date, result = parts
    return VirusScanInput(
        vendor=vendor, version=version, signature_date=date, result=result
    )


def _run_generate(args) -> int:
    if not os.path.exists(args.package):
        print(f"error: package not found: {args.package}", file=sys.stderr)
        return 2
    try:
        scans = [_parse_virus_scan(s) for s in args.virus_scan]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.scan_with_clamav:
        from .clamav import ClamAVError, scan_to_virus_scan_input

        try:
            clam_entry = scan_to_virus_scan_input(
                args.package,
                clamscan_path=args.clamscan_path,
                database=args.clamav_database,
            )
        except ClamAVError as exc:
            print(f"error: ClamAV scan failed: {exc}", file=sys.stderr)
            return 2
        print(
            f"ClamAV scan clean: vendor={clam_entry.vendor} "
            f"version={clam_entry.version} date={clam_entry.signature_date}",
            file=sys.stderr,
        )
        scans.append(clam_entry)

    inp = ManifestInputs(
        originator=args.originator,
        product=args.product,
        payload_version=args.payload_version,
        arch=args.arch,
        des_version=args.des_version,
        cpe=args.cpe,
        routing=args.routing,
        workflow_id=args.workflow_id,
        userkey=args.userkey,
        block_size_human=args.block_size,
        hash_type=args.hash_type,
        virus_scans=scans,
        include_vendor_checksum=not args.no_vendor_checksum,
    )

    signing = bool(args.sign_with)
    # Signing requires a TDF-wrapped manifest as the signer's input.
    fmt = "tdf" if signing else args.format

    try:
        if fmt == "cdsmanifest":
            xml = generate_cdsmanifest(args.package, inp)
        else:
            payload_uri = args.payload_uri or os.path.basename(args.package)
            xml = generate_tdf(
                args.package,
                inp,
                payload_uri=payload_uri,
                signature_algorithm=args.signature_algorithm,
                media_type=args.media_type,
                for_signing=signing,
            )
    except GenerateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error reading package: {exc}", file=sys.stderr)
        return 2

    if signing:
        return _sign_generated(args, xml)

    if args.out:
        from .pathsafe import sanitize_path, UnsafePathError

        try:
            safe_out = sanitize_path(args.out, "output path", must_exist=False)
        except UnsafePathError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        with open(safe_out, "wb") as fh:
            fh.write(xml)
        note = (
            " (UNSIGNED TDF placeholder — sign with the official SDK signer before "
            "transfer)"
            if fmt == "tdf"
            else " (unsigned cdsmanifest)"
        )
        print(f"wrote {args.out}{note}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(xml)
    return 0


def _sign_generated(args, unsigned_xml: bytes) -> int:
    """Write the unsigned TDF to a temp file and invoke the SDK signer."""
    import tempfile

    from .sign_hook import SignRequest, run_signer

    if not args.out:
        print("error: --out is required when --sign-with is used", file=sys.stderr)
        return 2

    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb", suffix=".unsigned.tdf.xml", delete=False
        ) as fh:
            fh.write(unsigned_xml)
            tmp = fh.name

        req = SignRequest(
            signer_path=args.sign_with,
            method=args.signer_method,
            unsigned_tdf_path=tmp,
            output_path=args.out,
            python_exe=args.signer_python or sys.executable,
            region=args.signer_region,
            private_key=args.private_key,
            public_cert=args.public_cert_sign,
            passphrase=args.passphrase,
            kms_arn=args.kms_arn,
            issuer=args.signer_issuer,
            subject=args.signer_subject,
        )
        result = run_signer(req)
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)

    if result.ok:
        print(f"signed: {result.detail}", file=sys.stderr)
        if result.stdout.strip():
            print(result.stdout.strip(), file=sys.stderr)
        return 0

    print(f"error: {result.detail}", file=sys.stderr)
    if result.command:
        print("command: " + " ".join(result.command), file=sys.stderr)
    if result.stderr.strip():
        print("--- signer stderr ---", file=sys.stderr)
        print(result.stderr.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
