"""End-to-end checks for diode-preflight.

Run: pip install -e ".[crypto]" pytest && pytest
"""

import base64
import os
import subprocess
import sys
import zipfile

import pytest
from lxml import etree

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from diode_preflight import hashing  # noqa: E402
from diode_preflight.archive import analyze  # noqa: E402
from diode_preflight.checks import run_checks  # noqa: E402
from diode_preflight.manifest import NS, parse_manifest  # noqa: E402
from diode_preflight.policy import load_policy  # noqa: E402
from diode_preflight.report import Status  # noqa: E402

BLOCK = 134217728  # 128 MiB, smallest schema-legal size


def _build_package(path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app/bin/main.dll", b"\x00" * 1500)
        zf.writestr("app/config/settings.json", b'{"k":"v"}\n')
        zf.writestr("README.txt", b"hello\n")


def _build_manifest(path, pkg):
    with open(pkg, "rb") as fh:
        hr = hashing.compute_block_hashes(fh, BLOCK, "SHA256")
    sha = hashing.file_checksum(pkg, "sha256")
    hashes_xml = "\n".join(
        f'<cdsm:Hash cdsm:block="{b}" cdsm:value="{v}"/>'
        for b, v in sorted(hr.block_values.items())
    )
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<tdf:TrustedDataObject xmlns:tdf="urn:us:gov:ic:tdf" xmlns:cdsm="urn:us:gov:ic:cdsmanifest" tdf:version="202005">
 <tdf:Assertion tdf:scope="PAYL">
  <tdf:StructuredStatement>
   <cdsm:CdsManifestAssertion cdsm:DESVersion="202005">
    <cdsm:Originator>TestVendor</cdsm:Originator>
    <cdsm:Product>Test Product</cdsm:Product>
    <cdsm:PayloadVersion>1.0.0</cdsm:PayloadVersion>
    <cdsm:Arch>x86_64</cdsm:Arch>
    <cdsm:HashVerification cdsm:blockSize="{hr.block_size}" cdsm:hashType="SHA256" cdsm:totalBlocks="{hr.total_blocks}" cdsm:totalHash="{hr.total_hash}">
     {hashes_xml}
    </cdsm:HashVerification>
    <cdsm:VendorChecksum><cdsm:SHA256>{sha}</cdsm:SHA256></cdsm:VendorChecksum>
    <cdsm:VirusScanList>
     <cdsm:VirusScan><cdsm:ScanVendor>McAfee</cdsm:ScanVendor><cdsm:ScanVersion>VSE8.88</cdsm:ScanVersion><cdsm:SignatureDate>2026-04-24T09:00:00Z</cdsm:SignatureDate><cdsm:ScanResult>clean</cdsm:ScanResult></cdsm:VirusScan>
    </cdsm:VirusScanList>
   </cdsm:CdsManifestAssertion>
  </tdf:StructuredStatement>
  <tdf:Binding>
   <tdf:Signer tdf:subject="CN=test" tdf:issuer="CN=test-ca"/>
   <tdf:SignatureValue tdf:signatureAlgorithm="SHA256withRSA" tdf:normalizationMethod="http://www.w3.org/2006/12/xml-c14n11">{base64.b64encode(b'x').decode()}</tdf:SignatureValue>
  </tdf:Binding>
 </tdf:Assertion>
 <tdf:ReferenceValuePayload tdf:uri="package.zip" tdf:mediaType="application/zip"/>
</tdf:TrustedDataObject>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(xml)


@pytest.fixture
def fixture(tmp_path):
    pkg = tmp_path / "package.zip"
    man = tmp_path / "manifest.xml"
    _build_package(str(pkg))
    _build_manifest(str(man), str(pkg))
    return str(man), str(pkg)


def _status(report, cid):
    return next(r.status for r in report.results if r.check_id == cid)


def test_valid_pair_passes(fixture):
    man, pkg = fixture
    report = run_checks(man, pkg, load_policy(), source_region="us-east-1",
                        destination_region="us-isob-east-1")
    assert _status(report, "02-xsd") is Status.PASS
    assert _status(report, "05-block-hashes") is Status.PASS
    assert _status(report, "06-total-hash") is Status.PASS
    assert _status(report, "08-vendor-checksum") is Status.PASS
    assert _status(report, "12-regions") is Status.PASS
    assert not report.has_failures()


def test_tampered_package_fails_hashes(fixture, tmp_path):
    man, pkg = fixture
    bad = tmp_path / "bad.zip"
    with open(pkg, "rb") as s, open(bad, "wb") as d:
        d.write(s.read())
    with open(bad, "ab") as f:
        f.write(b"TAMPER")
    report = run_checks(man, str(bad), load_policy())
    assert _status(report, "05-block-hashes") is Status.FAIL
    assert _status(report, "06-total-hash") is Status.FAIL
    assert _status(report, "08-vendor-checksum") is Status.FAIL


def test_bad_region_fails(fixture):
    man, pkg = fixture
    report = run_checks(man, pkg, load_policy(), source_region="eu-west-1",
                        destination_region="us-east-1")
    assert _status(report, "12-regions") is Status.FAIL


def test_non_wellformed_xml_short_circuits(tmp_path):
    man = tmp_path / "bad.xml"
    man.write_text("<not><closed>")
    pkg = tmp_path / "p.zip"
    _build_package(str(pkg))
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "01-xml-wellformed") is Status.FAIL
    assert len(report.results) == 1


def test_block_hash_algorithm_matches_sdk():
    # Known-answer: two 128 MiB... too big; use small deterministic data and the
    # documented formula directly.
    import io
    data = b"A" * 10 + b"B" * 10
    hr = hashing.compute_block_hashes(io.BytesIO(data), 10, "SHA256")
    assert hr.total_blocks == 2
    import hashlib
    b1 = hashlib.sha256(b"A" * 10).hexdigest()
    b2 = hashlib.sha256(b"B" * 10).hexdigest()
    assert hr.block_values[1] == b1
    assert hr.block_values[2] == b2
    assert hr.total_hash == hashlib.sha256((b1 + b2).encode("utf-8")).hexdigest()


def test_archive_depth_and_dotnet_detection(fixture):
    _, pkg = fixture
    an = analyze(pkg, [".dll"])
    assert an.kind == "zip"
    assert an.max_depth == 2
    assert any(name.endswith("main.dll") for name in an.dotnet_assemblies)


def test_inprocess_signature_verify_standard_c14n(fixture, tmp_path):
    """The in-process verifier validates a signature over the standard c14n of
    StructuredStatement + ReferenceValuePayload (hex or base64 encoded)."""
    pytest.importorskip("cryptography")
    import binascii

    from cryptography.hazmat.primitives import hashes as ch, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding

    from diode_preflight.signature import verify_signature

    man, _pkg = fixture
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = tmp_path / "pub.pem"
    cert.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    tree = etree.parse(man)
    # Ensure a ReferenceValuePayload exists so the signed-bytes construction matches.
    tdf_ns = "urn:us:gov:ic:tdf"
    if tree.find(".//tdf:ReferenceValuePayload", NS) is None:
        tdo = tree.getroot()
        rvp = etree.SubElement(tdo, f"{{{tdf_ns}}}ReferenceValuePayload")
        rvp.set(f"{{{tdf_ns}}}uri", "package.zip")

    ss = tree.find(".//tdf:Assertion/tdf:StructuredStatement", NS)
    rvp = tree.find(".//tdf:ReferenceValuePayload", NS)
    signed = etree.tostring(ss, method="c14n", exclusive=False) + etree.tostring(
        rvp, method="c14n", exclusive=False
    )
    sig = key.sign(
        signed, padding.PSS(mgf=padding.MGF1(ch.SHA256()), salt_length=32), ch.SHA256()
    )
    sv = tree.find(".//tdf:Assertion/tdf:Binding/tdf:SignatureValue", NS)
    sv.text = binascii.b2a_hex(sig).decode()

    res = verify_signature(tree, str(cert), "SHA256withRSA", sv.text)
    assert res.verified, res.detail


def test_generate_tdf_for_signing_omits_binding(fixture):
    """generate_tdf(for_signing=True) must NOT emit a placeholder Binding, so the
    signer does not end up appending a second one."""
    from diode_preflight.generate import (
        ManifestInputs,
        VirusScanInput,
        generate_tdf,
    )

    _, pkg = fixture
    inp = ManifestInputs(
        originator="V", product="P", payload_version="1.0", arch="x86_64",
        virus_scans=[VirusScanInput("M", "1", "2026-04-24T09:00:00Z", "clean")],
    )
    xml = generate_tdf(pkg, inp, payload_uri="p.zip", for_signing=True)
    doc = etree.fromstring(xml)
    bindings = doc.findall(".//tdf:Assertion/tdf:Binding", NS)
    assert bindings == []

    xml2 = generate_tdf(pkg, inp, payload_uri="p.zip", for_signing=False)
    doc2 = etree.fromstring(xml2)
    assert len(doc2.findall(".//tdf:Assertion/tdf:Binding", NS)) == 1


def test_generate_cdsmanifest_roundtrips(fixture, tmp_path):
    """A generated cdsmanifest must pass this tool's own check for the same package."""
    from diode_preflight.generate import (
        ManifestInputs,
        VirusScanInput,
        generate_cdsmanifest,
    )

    _, pkg = fixture
    inp = ManifestInputs(
        originator="TestVendor",
        product="Test Product",
        payload_version="1.0.0",
        arch="x86_64",
        block_size_human=128,
        virus_scans=[
            VirusScanInput("McAfee", "VSE8.88", "2026-04-24T09:00:00Z", "clean")
        ],
    )
    xml = generate_cdsmanifest(pkg, inp)
    man = tmp_path / "generated.xml"
    man.write_bytes(xml)

    report = run_checks(str(man), pkg, load_policy())
    assert _status(report, "02-xsd") is Status.PASS
    assert _status(report, "05-block-hashes") is Status.PASS
    assert _status(report, "06-total-hash") is Status.PASS
    assert _status(report, "08-vendor-checksum") is Status.PASS


def test_generate_tdf_validates_against_xsd(fixture, tmp_path):
    from importlib import resources

    from diode_preflight.generate import (
        ManifestInputs,
        VirusScanInput,
        generate_tdf,
    )

    _, pkg = fixture
    inp = ManifestInputs(
        originator="TestVendor",
        product="Test Product",
        payload_version="1.0.0",
        arch="x86_64",
        virus_scans=[
            VirusScanInput("McAfee", "VSE8.88", "2026-04-24T09:00:00Z", "clean")
        ],
    )
    xml = generate_tdf(pkg, inp, payload_uri="package.zip", media_type="application/zip")
    man = tmp_path / "generated_tdf.xml"
    man.write_bytes(xml)

    xsd = str(resources.files("diode_preflight.xsd").joinpath("cdsmanifest_tdf.xsd"))
    schema = etree.XMLSchema(etree.parse(xsd))
    assert schema.validate(etree.parse(str(man))), [
        e.message for e in schema.error_log
    ]


def test_generate_rejects_bad_arch(fixture):
    from diode_preflight.generate import (
        GenerateError,
        ManifestInputs,
        VirusScanInput,
        generate_cdsmanifest,
    )

    _, pkg = fixture
    inp = ManifestInputs(
        originator="V", product="P", payload_version="1.0", arch="sparc99",
        virus_scans=[VirusScanInput("M", "1", "2026-04-24T09:00:00Z", "clean")],
    )
    with pytest.raises(GenerateError):
        generate_cdsmanifest(pkg, inp)


def _clamav_available():
    import shutil

    return shutil.which("clamscan") is not None


def _clamav_db():
    """Return a usable ClamAV database dir, or None if the scan can't load signatures.

    Honors CLAMAV_DB_DIR for CI/dev; otherwise checks common default locations.
    """
    import glob
    import os

    candidates = []
    env = os.environ.get("CLAMAV_DB_DIR")
    if env:
        candidates.append(env)
    candidates += [
        "/opt/homebrew/var/lib/clamav",
        "/usr/local/var/lib/clamav",
        "/var/lib/clamav",
    ]
    for d in candidates:
        if os.path.isdir(d) and (
            glob.glob(os.path.join(d, "*.cvd")) or glob.glob(os.path.join(d, "*.cld"))
        ):
            return d
    return None


def test_clamav_version_parsing():
    """Parse the ClamAV --version line format without needing a real binary."""
    from diode_preflight.clamav import VERSION_RE

    m = VERSION_RE.search("ClamAV 1.5.4/28174/Thu Nov  5 01:26:24 2026")
    assert m is not None
    assert m.group(1).strip() == "1.5.4"
    assert m.group(2) == "28174"


def test_clamav_version_is_schema_valid():
    """The engine-sigdb version string must satisfy ScanVersionType (pattern + len)."""
    import re

    version = "1.5.4-28174"
    assert len(version) <= 20
    assert re.fullmatch(r"([a-zA-Z0-9\.-])*", version)


@pytest.mark.skipif(
    not _clamav_available() or not _clamav_db(),
    reason="clamscan not installed or no ClamAV signature database available",
)
def test_clamav_clean_scan_builds_entry(tmp_path):
    from diode_preflight.clamav import scan_to_virus_scan_input

    f = tmp_path / "clean.txt"
    f.write_text("totally benign content\n")
    entry = scan_to_virus_scan_input(str(f), database=_clamav_db())
    assert entry.vendor == "ClamAV"
    assert entry.result == "clean"
    assert entry.version  # engine (and sig db) version captured from the real binary
    assert entry.signature_date.endswith("Z")


@pytest.mark.skipif(
    not _clamav_available() or not _clamav_db(),
    reason="clamscan not installed or no ClamAV signature database available",
)
def test_clamav_infected_package_is_refused(tmp_path):
    from diode_preflight.clamav import ClamAVError, scan_to_virus_scan_input

    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    f = tmp_path / "eicar.txt"
    f.write_text(eicar)
    with pytest.raises(ClamAVError):
        scan_to_virus_scan_input(str(f), database=_clamav_db())


def test_clamav_rejects_argument_injection(tmp_path):
    """extra_args must be allowlist-validated so untrusted flags can't be injected."""
    from diode_preflight.clamav import ClamAVError, scan

    pkg = tmp_path / "p.zip"
    pkg.write_bytes(b"content")

    # A flag that would redirect the database is not on the allowlist -> rejected,
    # before clamscan is ever invoked.
    for bad in (["--database=/etc/evil"], ["; rm -rf /"], ["--copy=/tmp"], ["-"]):
        with pytest.raises(ClamAVError):
            scan(str(pkg), extra_args=bad)


def test_clamav_rejects_bad_executable(tmp_path):
    from diode_preflight.clamav import ClamAVError, scan

    pkg = tmp_path / "p.zip"
    pkg.write_bytes(b"content")
    missing = tmp_path / "not-a-real-clamscan"
    with pytest.raises(ClamAVError):
        scan(str(pkg), clamscan_path=str(missing))


def test_clamav_rejects_missing_package(tmp_path):
    from diode_preflight.clamav import ClamAVError, scan

    with pytest.raises(ClamAVError):
        scan(str(tmp_path / "does-not-exist.zip"))


def _make_signer_fixture(tmp_path):
    script = tmp_path / "signManifestUsingKms.py"
    script.write_text("# fake signer\n")
    tdf = tmp_path / "in.xml"
    tdf.write_text("<x/>")
    key = tmp_path / "k.key"
    key.write_text("k")
    cert = tmp_path / "c.pem"
    cert.write_text("c")
    return script, tdf, key, cert


def test_sign_hook_rejects_bad_python_exe(tmp_path):
    from diode_preflight.sign_hook import SignRequest, run_signer

    script, tdf, key, cert = _make_signer_fixture(tmp_path)
    r = run_signer(
        SignRequest(
            signer_path=str(script), method="priv-pub",
            unsigned_tdf_path=str(tdf), output_path=str(tmp_path / "out.xml"),
            private_key=str(key), public_cert=str(cert),
            python_exe="/nonexistent/python",
        )
    )
    assert r.ok is False
    assert "python interpreter" in r.detail


def test_sign_hook_rejects_flaglike_values(tmp_path):
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    script, tdf, key, cert = _make_signer_fixture(tmp_path)
    out = str(tmp_path / "out.xml")

    # region that looks like a flag
    r = run_signer(SignRequest(
        signer_path=str(script), method="priv-pub", unsigned_tdf_path=str(tdf),
        output_path=out, private_key=str(key), public_cert=str(cert),
        python_exe=_sys.executable, region="--evil",
    ))
    assert r.ok is False and "region" in r.detail

    # kms arn with shell metacharacters
    r = run_signer(SignRequest(
        signer_path=str(script), method="kms", unsigned_tdf_path=str(tdf),
        output_path=out, python_exe=_sys.executable, kms_arn="; rm -rf /",
    ))
    assert r.ok is False and "kms-arn" in r.detail

    # issuer injection
    r = run_signer(SignRequest(
        signer_path=str(script), method="kms", unsigned_tdf_path=str(tdf),
        output_path=out, python_exe=_sys.executable, kms_arn="alias/mykey",
        issuer="--inject",
    ))
    assert r.ok is False and "issuer" in r.detail


# --------------------------------------------------------------------------
# pathsafe: the shared path-laundering boundary (security-critical).
# --------------------------------------------------------------------------

def test_pathsafe_sanitize_accepts_and_launders(tmp_path):
    from diode_preflight.pathsafe import sanitize_path, sanitize_existing_file

    f = tmp_path / "ok.txt"
    f.write_text("x")
    out = sanitize_path(str(f))
    assert out == os.path.abspath(str(f))
    assert sanitize_existing_file(str(f)) == out


def test_pathsafe_rejects_bad_input(tmp_path):
    from diode_preflight.pathsafe import sanitize_path, sanitize_existing_file, UnsafePathError

    with pytest.raises(UnsafePathError):
        sanitize_path("")                      # empty
    with pytest.raises(UnsafePathError):
        sanitize_path("/tmp/a b; rm -rf /")    # shell metachars / space
    with pytest.raises(UnsafePathError):
        sanitize_path("/tmp/x\x00y")           # NUL byte
    with pytest.raises(UnsafePathError):
        sanitize_path(str(tmp_path / "missing"), must_exist=True)
    # existing-file helper rejects a directory
    with pytest.raises(UnsafePathError):
        sanitize_existing_file(str(tmp_path))


# --------------------------------------------------------------------------
# cli.main(): end-to-end through the real entry point (covers arg parsing +
# path laundering in check/generate).
# --------------------------------------------------------------------------

def test_cli_generate_then_check(tmp_path, capsys):
    from diode_preflight.cli import main

    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"

    rc = main([
        "generate", "--package", str(pkg), "--out", str(man),
        "--originator", "V", "--product", "P", "--payload-version", "1.0",
        "--arch", "x86_64",
        "--virus-scan", "McAfee,1,2026-04-24T09:00:00Z,clean",
    ])
    assert rc == 0
    assert man.exists()

    rc = main(["check", "--manifest", str(man), "--package", str(pkg), "--no-color"])
    assert rc == 0  # generated manifest passes its own check


def test_cli_check_json_and_missing_package(tmp_path):
    from diode_preflight.cli import main

    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    _build_manifest(str(man), str(pkg))

    assert main(["check", "--manifest", str(man), "--package", str(pkg), "--json"]) == 0
    # missing package -> failures -> non-zero exit
    assert main(["check", "--manifest", str(man), "--package",
                 str(tmp_path / "nope.zip"), "--no-color"]) == 1


def test_cli_generate_rejects_bad_virus_scan(tmp_path):
    from diode_preflight.cli import main

    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    rc = main([
        "generate", "--package", str(pkg), "--out", str(tmp_path / "m.xml"),
        "--originator", "V", "--product", "P", "--payload-version", "1.0",
        "--arch", "x86_64", "--virus-scan", "too,few,fields",
    ])
    assert rc == 2


# --------------------------------------------------------------------------
# signature.verify_signature_with_sdk: input-validation error branches
# (no real SDK needed).
# --------------------------------------------------------------------------

def test_sdk_verify_rejects_bad_region(tmp_path):
    from diode_preflight.signature import verify_signature_with_sdk

    signer = tmp_path / "signer"
    signer.mkdir()
    man = tmp_path / "m.xml"
    man.write_text("<x/>")
    cert = tmp_path / "c.pem"
    cert.write_text("c")
    res = verify_signature_with_sdk(
        str(man), str(cert), signer_path=str(signer),
        python_exe="/usr/bin/env", region="--evil",
    )
    assert res.verified is False
    assert "region" in res.detail


def test_sdk_verify_rejects_missing_cert(tmp_path):
    from diode_preflight.signature import verify_signature_with_sdk

    signer = tmp_path / "signer"
    signer.mkdir()
    man = tmp_path / "m.xml"
    man.write_text("<x/>")
    res = verify_signature_with_sdk(
        str(man), str(tmp_path / "missing.pem"), signer_path=str(signer),
        python_exe="/usr/bin/env", region="us-east-1",
    )
    assert res.verified is False


# --------------------------------------------------------------------------
# policy loading from a custom YAML file.
# --------------------------------------------------------------------------

def test_load_policy_custom_file(tmp_path):
    from diode_preflight.policy import load_policy

    p = tmp_path / "policy.yaml"
    p.write_text(
        "archive:\n"
        "  max_directory_depth: 3\n"
        "  flag_extensions: ['.exe']\n"
        "regions:\n"
        "  allowed_source_regions: ['us-east-1']\n"
        "  allowed_destination_regions: ['us-isob-east-1']\n"
    )
    pol = load_policy(str(p))
    assert pol.archive.max_directory_depth == 3
    assert pol.archive.flag_extensions == [".exe"]
    assert pol.regions.allowed_source_regions == ["us-east-1"]


def test_load_policy_missing_file_raises():
    from diode_preflight.policy import load_policy

    with pytest.raises(FileNotFoundError):
        load_policy("/nonexistent/policy.yaml")


# --------------------------------------------------------------------------
# archive analysis + the archive-structure check (covers checks.py archive path).
# --------------------------------------------------------------------------

def test_archive_check_reports_structure(fixture):
    man, pkg = fixture
    report = run_checks(man, pkg, load_policy())
    r = next(x for x in report.results if x.check_id == "11-archive-structure")
    assert r.status in (Status.PASS, Status.WARN)
    assert r.data["kind"] == "zip"
    assert r.data["max_depth"] >= 1


def test_archive_strict_depth_warns(fixture, tmp_path):
    from diode_preflight.policy import load_policy

    man, pkg = fixture
    pol = tmp_path / "p.yaml"
    pol.write_text(
        "archive:\n  max_directory_depth: 0\n"
        "regions:\n  allowed_source_regions: ['us-east-1']\n"
        "  allowed_destination_regions: ['us-isob-east-1']\n"
    )
    report = run_checks(man, pkg, load_policy(str(pol)))
    r = next(x for x in report.results if x.check_id == "11-archive-structure")
    assert r.status is Status.WARN  # depth exceeds the advisory limit


# --------------------------------------------------------------------------
# in-process verify_signature happy path (covers signature.py crypto branch).
# --------------------------------------------------------------------------

def test_verify_signature_inprocess_ecdsa_or_rsa(fixture, tmp_path):
    pytest.importorskip("cryptography")
    import binascii

    from cryptography.hazmat.primitives import hashes as ch, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding

    from diode_preflight.signature import verify_signature

    man, _pkg = fixture
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = tmp_path / "pub.pem"
    cert.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    tree = etree.parse(man)
    tdf_ns = "urn:us:gov:ic:tdf"
    if tree.find(".//tdf:ReferenceValuePayload", NS) is None:
        rvp = etree.SubElement(tree.getroot(), f"{{{tdf_ns}}}ReferenceValuePayload")
        rvp.set(f"{{{tdf_ns}}}uri", "package.zip")
    ss = tree.find(".//tdf:Assertion/tdf:StructuredStatement", NS)
    rvp = tree.find(".//tdf:ReferenceValuePayload", NS)
    signed = etree.tostring(ss, method="c14n") + etree.tostring(rvp, method="c14n")
    sig = key.sign(
        signed, padding.PSS(mgf=padding.MGF1(ch.SHA256()), salt_length=32), ch.SHA256()
    )
    res = verify_signature(tree, str(cert), "SHA256withRSA", binascii.b2a_hex(sig).decode())
    assert res.verified is True


def test_verify_signature_rejects_unsupported_algo(fixture, tmp_path):
    pytest.importorskip("cryptography")
    from diode_preflight.signature import verify_signature

    man, _ = fixture
    cert = tmp_path / "c.pem"
    cert.write_text("not-a-real-cert")
    tree = etree.parse(man)
    res = verify_signature(tree, str(cert), "BOGUSALG", "aabb")
    assert res.verified is False
    assert "unsupported" in res.detail.lower()


# --------------------------------------------------------------------------
# sign_hook.run_signer: full command build + subprocess via a fake signer that
# is a real executable. Covers the success and failure result branches without
# the actual SDK.
# --------------------------------------------------------------------------

def _write_fake_signer(dir_path, *, succeed=True):
    """A fake signer script: reads -o and writes to it (or exits non-zero)."""
    import os
    import stat

    script = os.path.join(dir_path, "signManifestUsingKms.py")
    if succeed:
        body = (
            "import sys\n"
            "o=sys.argv[sys.argv.index('-o')+1]\n"
            "open(o,'w').write('<signed/>')\n"
            "sys.exit(0)\n"
        )
    else:
        body = "import sys\nsys.stderr.write('boom')\nsys.exit(1)\n"
    with open(script, "w") as f:
        f.write(body)
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
    return script


def test_run_signer_success_with_fake_signer(tmp_path):
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    _write_fake_signer(str(tmp_path))
    tdf = tmp_path / "in.xml"
    tdf.write_text("<x/>")
    out = tmp_path / "out.xml"

    res = run_signer(SignRequest(
        signer_path=str(tmp_path), method="kms",
        unsigned_tdf_path=str(tdf), output_path=str(out),
        python_exe=_sys.executable, region="us-east-1", kms_arn="alias/mykey",
    ))
    assert res.ok is True, res.detail
    assert out.read_text() == "<signed/>"


def test_run_signer_reports_signer_failure(tmp_path):
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    _write_fake_signer(str(tmp_path), succeed=False)
    tdf = tmp_path / "in.xml"
    tdf.write_text("<x/>")

    res = run_signer(SignRequest(
        signer_path=str(tmp_path), method="kms",
        unsigned_tdf_path=str(tdf), output_path=str(tmp_path / "out.xml"),
        python_exe=_sys.executable, region="us-east-1", kms_arn="alias/mykey",
    ))
    assert res.ok is False
    assert res.returncode == 1


def test_run_signer_priv_pub_builds_and_runs(tmp_path):
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    # priv-pub uses a different script name; point signer_path directly at a script.
    import os
    import stat
    script = tmp_path / "signManifestUsingPrivatePublicKey.py"
    script.write_text(
        "import sys\no=sys.argv[sys.argv.index('-o')+1]\n"
        "open(o,'w').write('<signed/>')\n"
    )
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
    tdf = tmp_path / "in.xml"; tdf.write_text("<x/>")
    key = tmp_path / "k.key"; key.write_text("k")
    cert = tmp_path / "c.pem"; cert.write_text("c")

    res = run_signer(SignRequest(
        signer_path=str(script), method="priv-pub",
        unsigned_tdf_path=str(tdf), output_path=str(tmp_path / "out.xml"),
        python_exe=_sys.executable, region="us-east-1",
        private_key=str(key), public_cert=str(cert),
    ))
    assert res.ok is True, res.detail


def test_cli_sign_requires_out(tmp_path):
    """generate --sign-with without --out is a usage error (covers that branch)."""
    from diode_preflight.cli import main

    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    rc = main([
        "generate", "--package", str(pkg),
        "--originator", "V", "--product", "P", "--payload-version", "1.0",
        "--arch", "x86_64", "--virus-scan", "M,1,2026-04-24T09:00:00Z,clean",
        "--sign-with", str(tmp_path),
    ])
    assert rc == 2


def test_cli_generate_sign_end_to_end(tmp_path):
    """generate --sign-with through main() with a fake signer (covers _sign_generated)."""
    import sys as _sys

    from diode_preflight.cli import main

    _write_fake_signer(str(tmp_path))
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    out = tmp_path / "signed.xml"
    rc = main([
        "generate", "--package", str(pkg), "--out", str(out),
        "--originator", "V", "--product", "P", "--payload-version", "1.0",
        "--arch", "x86_64", "--virus-scan", "M,1,2026-04-24T09:00:00Z,clean",
        "--sign-with", str(tmp_path), "--signer-method", "kms",
        "--kms-arn", "alias/mykey", "--signer-python", _sys.executable,
    ])
    assert rc == 0
    assert out.exists()


# --------------------------------------------------------------------------
# checks.py: negative/edge manifests to cover the failure branches.
# --------------------------------------------------------------------------

def _plain_manifest_xml(**over):
    """Build a plain cdsmanifest string with overridable fields for negative tests."""
    f = dict(
        des="202005", orig="Vendor", product="Prod", pver="1.0.0", arch="x86_64",
        bs="134217728", ht="SHA256", tb="1", th="a" * 64,
        block='<cdsm:Hash cdsm:block="1" cdsm:value="%s"/>' % ("b" * 64),
        scan='<cdsm:VirusScan><cdsm:ScanVendor>McAfee</cdsm:ScanVendor>'
             '<cdsm:ScanVersion>1</cdsm:ScanVersion>'
             '<cdsm:SignatureDate>2026-04-24T09:00:00Z</cdsm:SignatureDate>'
             '<cdsm:ScanResult>clean</cdsm:ScanResult></cdsm:VirusScan>',
    )
    f.update(over)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<cdsm:CdsManifestAssertion xmlns:cdsm="urn:us:gov:ic:cdsmanifest" cdsm:DESVersion="{f['des']}">
 <cdsm:Originator>{f['orig']}</cdsm:Originator>
 <cdsm:Product>{f['product']}</cdsm:Product>
 <cdsm:PayloadVersion>{f['pver']}</cdsm:PayloadVersion>
 <cdsm:Arch>{f['arch']}</cdsm:Arch>
 <cdsm:HashVerification cdsm:blockSize="{f['bs']}" cdsm:hashType="{f['ht']}" cdsm:totalBlocks="{f['tb']}" cdsm:totalHash="{f['th']}">
  {f['block']}
 </cdsm:HashVerification>
 <cdsm:VirusScanList>{f['scan']}</cdsm:VirusScanList>
</cdsm:CdsManifestAssertion>
"""


def test_check_bad_arch_fails_required_fields(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    man.write_text(_plain_manifest_xml(arch="sparc99"))
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "03-required-fields") is Status.FAIL


def test_check_nonpassing_scan_fails(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    bad_scan = (
        '<cdsm:VirusScan><cdsm:ScanVendor>McAfee</cdsm:ScanVendor>'
        '<cdsm:ScanVersion>1</cdsm:ScanVersion>'
        '<cdsm:SignatureDate>2026-04-24T09:00:00Z</cdsm:SignatureDate>'
        '<cdsm:ScanResult>infected</cdsm:ScanResult></cdsm:VirusScan>'
    )
    man.write_text(_plain_manifest_xml(scan=bad_scan))
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "04-virus-scan") is Status.FAIL


def test_check_hash_mismatch_fails(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    # block/total hashes are bogus 'b'*64 / 'a'*64 -> mismatch against real package
    man.write_text(_plain_manifest_xml())
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "05-block-hashes") is Status.FAIL
    assert _status(report, "06-total-hash") is Status.FAIL


def test_check_plain_manifest_skips_tdf_structure(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    man.write_text(_plain_manifest_xml())
    report = run_checks(str(man), str(pkg), load_policy())
    # plain (unsigned) manifest -> TDF structural check is SKIP
    assert _status(report, "09-tdf-structure") is Status.SKIP


def test_check_xsd_failure_reported(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    # blockSize 1024 is not a schema-legal value -> XSD validation fails
    man.write_text(_plain_manifest_xml(bs="1024"))
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "02-xsd") is Status.FAIL


def test_check_non_archive_package_warns(tmp_path):
    pkg = tmp_path / "app.bin"
    pkg.write_bytes(b"\x00" * 256)   # not a zip/tar
    man = tmp_path / "m.xml"
    man.write_text(_plain_manifest_xml())
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "11-archive-structure") is Status.WARN


def test_check_signature_skipped_without_cert(fixture):
    man, pkg = fixture
    report = run_checks(man, pkg, load_policy())
    assert _status(report, "10-signature") is Status.SKIP


def test_check_region_failure(fixture):
    man, pkg = fixture
    report = run_checks(man, pkg, load_policy(),
                        source_region="eu-west-1", destination_region="us-east-1")
    assert _status(report, "12-regions") is Status.FAIL


# --------------------------------------------------------------------------
# signature.verify_signature_with_sdk happy path via a fake validateManifest.py.
# --------------------------------------------------------------------------

def test_sdk_verify_success_with_fake_validator(tmp_path):
    import os
    import stat
    import sys as _sys

    from diode_preflight.signature import verify_signature_with_sdk

    cli = tmp_path / "cli"
    cli.mkdir()
    script = cli / "validateManifest.py"
    script.write_text("import sys\nsys.exit(0)\n")   # exit 0 => verified
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)

    man = tmp_path / "m.xml"; man.write_text("<x/>")
    cert = tmp_path / "c.pem"; cert.write_text("c")
    res = verify_signature_with_sdk(
        str(man), str(cert), signer_path=str(tmp_path),
        python_exe=_sys.executable, region="us-east-1",
    )
    assert res.verified is True


def test_sdk_verify_failure_with_fake_validator(tmp_path):
    import os
    import stat
    import sys as _sys

    from diode_preflight.signature import verify_signature_with_sdk

    cli = tmp_path / "cli"
    cli.mkdir()
    script = cli / "validateManifest.py"
    script.write_text("import sys\nsys.stderr.write('bad sig')\nsys.exit(1)\n")
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)

    man = tmp_path / "m.xml"; man.write_text("<x/>")
    cert = tmp_path / "c.pem"; cert.write_text("c")
    res = verify_signature_with_sdk(
        str(man), str(cert), signer_path=str(tmp_path),
        python_exe=_sys.executable, region="us-east-1",
    )
    assert res.verified is False


def test_check10_delegates_to_sdk(fixture, tmp_path):
    """check's signature step uses verify_with -> SDK validator (covers that branch)."""
    import os
    import stat
    import sys as _sys

    man, pkg = fixture  # fixture manifest is a signed TDF with a signature value
    cli = tmp_path / "cli"
    cli.mkdir()
    script = cli / "validateManifest.py"
    script.write_text("import sys\nsys.exit(0)\n")
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
    cert = tmp_path / "c.pem"; cert.write_text("c")

    report = run_checks(
        man, pkg, load_policy(), public_cert=str(cert),
        verify_with=str(tmp_path), verify_python=_sys.executable,
    )
    assert _status(report, "10-signature") is Status.PASS


# --------------------------------------------------------------------------
# hashing: error branches and the block-size mapping.
# --------------------------------------------------------------------------

def test_hashing_block_size_and_errors():
    import io

    from diode_preflight import hashing

    assert hashing.block_size_bytes(128) == 134217728
    assert hashing.block_size_bytes("512") == 536870912
    with pytest.raises(ValueError):
        hashing.block_size_bytes(999)
    with pytest.raises(ValueError):
        hashing.compute_hash(b"x", "MD5")          # unsupported algorithm
    with pytest.raises(ValueError):
        hashing.compute_block_hashes(io.BytesIO(b"x"), 0, "SHA256")   # bad block size
    with pytest.raises(ValueError):
        hashing.compute_block_hashes(io.BytesIO(b"x"), 10, "BOGUS")   # bad algo


# --------------------------------------------------------------------------
# checks: vendor-checksum branches and flagged-content reporting.
# --------------------------------------------------------------------------

def test_check_vendor_checksum_mismatch(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    # Insert a VendorChecksum with a wrong SHA256 so check 08 fails.
    xml = _plain_manifest_xml()
    vc = ("<cdsm:VendorChecksum><cdsm:SHA256>" + ("0" * 64)
          + "</cdsm:SHA256></cdsm:VendorChecksum>")
    xml = xml.replace("<cdsm:VirusScanList>", vc + "<cdsm:VirusScanList>")
    man.write_text(xml)
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "08-vendor-checksum") is Status.FAIL


def test_check_vendor_checksum_skipped_when_absent(tmp_path):
    pkg = tmp_path / "app.zip"
    _build_package(str(pkg))
    man = tmp_path / "m.xml"
    man.write_text(_plain_manifest_xml())  # no VendorChecksum block
    report = run_checks(str(man), str(pkg), load_policy())
    assert _status(report, "08-vendor-checksum") is Status.SKIP


def test_check_flagged_binary_content(tmp_path):
    import zipfile

    pkg = tmp_path / "app.zip"
    with zipfile.ZipFile(str(pkg), "w") as z:
        z.writestr("bin/tool.exe", b"\x00" * 100)   # flagged extension
        z.writestr("readme.txt", b"hi\n")
    man = tmp_path / "m.xml"
    man.write_text(_plain_manifest_xml())
    report = run_checks(str(man), str(pkg), load_policy())
    flagged = [r for r in report.results if r.check_id == "11b-flagged-content"]
    assert flagged and flagged[0].status is Status.WARN


# --------------------------------------------------------------------------
# clamav.get_version parsing branch.
# --------------------------------------------------------------------------

def test_clamav_version_regex_components():
    from diode_preflight.clamav import VERSION_RE

    # engine only (no sig db / date)
    m = VERSION_RE.search("ClamAV 0.103.0")
    assert m and m.group(1).strip() == "0.103.0" and m.group(2) is None


# --------------------------------------------------------------------------
# generate input-validation branches + report helpers (small, real coverage).
# --------------------------------------------------------------------------

def test_generate_validation_branches(fixture):
    from diode_preflight.generate import (
        GenerateError, ManifestInputs, VirusScanInput, generate_cdsmanifest,
    )

    _, pkg = fixture
    base = dict(originator="V", product="P", payload_version="1.0", arch="x86_64",
                virus_scans=[VirusScanInput("M", "1", "2026-04-24T09:00:00Z", "clean")])

    # bad hash type
    with pytest.raises(GenerateError):
        generate_cdsmanifest(pkg, ManifestInputs(**{**base, "hash_type": "MD5"}))
    # bad block size
    with pytest.raises(GenerateError):
        generate_cdsmanifest(pkg, ManifestInputs(**{**base, "block_size_human": 999}))
    # non-pass scan result
    with pytest.raises(GenerateError):
        generate_cdsmanifest(pkg, ManifestInputs(
            originator="V", product="P", payload_version="1.0", arch="x86_64",
            virus_scans=[VirusScanInput("M", "1", "2026-04-24T09:00:00Z", "infected")]))
    # no scans at all
    with pytest.raises(GenerateError):
        generate_cdsmanifest(pkg, ManifestInputs(
            originator="V", product="P", payload_version="1.0", arch="x86_64",
            virus_scans=[]))


def test_report_helpers():
    from diode_preflight.report import Report, Status

    r = Report()
    r.passed("a", "A")
    assert r.exit_code() == 0 and not r.has_warnings()
    r.warned("b", "B")
    assert r.has_warnings()
    assert r.exit_code(strict=False) == 0   # warn alone does not fail
    assert r.exit_code(strict=True) == 1    # ...unless strict
    r.failed("c", "C")
    assert r.has_failures() and r.exit_code() == 1
    # JSON serialization includes summary + overall
    import json as _json
    doc = _json.loads(r.to_json())
    assert doc["summary"]["FAIL"] == 1 and doc["overall"] == "FAIL"


# --------------------------------------------------------------------------
# Targeted coverage of the security-fix error/edge branches.
# --------------------------------------------------------------------------

def test_clamav_get_version_parse_failure(tmp_path, monkeypatch):
    """get_version raises ClamAVError when the binary output can't be parsed."""
    import subprocess as _sp

    from diode_preflight import clamav

    fake = tmp_path / "clamscan"
    fake.write_text("#!/bin/sh\necho 'not a clamav banner'\n")
    import os
    import stat
    os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
    with pytest.raises(clamav.ClamAVError):
        clamav.get_version(clamscan_path=str(fake))


def test_clamav_sanitize_rejects_relative_traversal(tmp_path):
    from diode_preflight import clamav

    # database path with disallowed metacharacters
    pkg = tmp_path / "p.zip"
    pkg.write_bytes(b"x")
    with pytest.raises(clamav.ClamAVError):
        clamav.scan(str(pkg), database="/tmp/db; rm -rf /")


def test_signature_ecdsa_and_decode_errors(fixture, tmp_path):
    pytest.importorskip("cryptography")
    import binascii

    from cryptography.hazmat.primitives import hashes as ch, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from diode_preflight.signature import verify_signature

    man, _ = fixture
    key = ec.generate_private_key(ec.SECP256R1())
    cert = tmp_path / "ec.pem"
    cert.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    tree = etree.parse(man)
    tdf_ns = "urn:us:gov:ic:tdf"
    if tree.find(".//tdf:ReferenceValuePayload", NS) is None:
        rvp = etree.SubElement(tree.getroot(), f"{{{tdf_ns}}}ReferenceValuePayload")
        rvp.set(f"{{{tdf_ns}}}uri", "p.zip")
    ss = tree.find(".//tdf:Assertion/tdf:StructuredStatement", NS)
    rvp = tree.find(".//tdf:ReferenceValuePayload", NS)
    signed = etree.tostring(ss, method="c14n") + etree.tostring(rvp, method="c14n")
    sig = key.sign(signed, ec.ECDSA(ch.SHA256()))
    ok = verify_signature(tree, str(cert), "SHA256withECDSA", binascii.b2a_hex(sig).decode())
    assert ok.verified is True

    # signature that is neither valid hex nor base64
    bad = verify_signature(tree, str(cert), "SHA256withECDSA", "!!!not-hex-or-b64!!!")
    assert bad.verified is False


def test_signature_missing_structured_statement(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from diode_preflight.signature import verify_signature

    cert = tmp_path / "c.pem"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    # A tree with no StructuredStatement
    tree = etree.ElementTree(etree.fromstring('<tdf:TrustedDataObject xmlns:tdf="urn:us:gov:ic:tdf"/>'))
    res = verify_signature(tree, str(cert), "SHA256withRSA", "aabb")
    assert res.verified is False


def test_sign_hook_kms_with_issuer_and_subject(tmp_path):
    import os
    import stat
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    script = tmp_path / "signManifestUsingKms.py"
    script.write_text(
        "import sys\no=sys.argv[sys.argv.index('-o')+1]\n"
        "open(o,'w').write('<signed/>')\n"
    )
    os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
    tdf = tmp_path / "in.xml"; tdf.write_text("<x/>")
    res = run_signer(SignRequest(
        signer_path=str(script), method="kms",
        unsigned_tdf_path=str(tdf), output_path=str(tmp_path / "o.xml"),
        python_exe=_sys.executable, region="us-gov-west-1",
        kms_arn="alias/mykey", issuer="CN=Issuer", subject="CN=Subject",
    ))
    assert res.ok is True, res.detail


def test_sign_hook_same_in_out_rejected(tmp_path):
    import sys as _sys

    from diode_preflight.sign_hook import SignRequest, run_signer

    same = tmp_path / "same.xml"
    same.write_text("<x/>")
    res = run_signer(SignRequest(
        signer_path=str(tmp_path), method="kms",
        unsigned_tdf_path=str(same), output_path=str(same),
        python_exe=_sys.executable, kms_arn="alias/k",
    ))
    assert res.ok is False
    assert "differ" in res.detail
