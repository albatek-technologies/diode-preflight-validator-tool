"""Generate a valid package + matching signed TDF manifest for testing.

Uses a small block size by MONKEY-PATCHING the human->bytes map so tests don't need
128 MiB files. The production tool uses the real 128/256/512 MiB sizes.
"""

import base64
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from diode_preflight import hashing  # noqa: E402

# Use the smallest schema-legal block size (128 MiB). A tiny test file yields a
# single block, which is schema-valid and still exercises the full hash pipeline.
TEST_BLOCK_SIZE = 134217728


def build(out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    pkg = os.path.join(out_dir, "package.zip")

    # Build a zip with some nested dirs + a fake .dll to exercise detectors.
    with zipfile.ZipFile(pkg, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app/bin/main.dll", os.urandom(1500))
        zf.writestr("app/config/settings.json", b'{"k":"v"}\n')
        zf.writestr("app/data/payload.bin", os.urandom(2600))
        zf.writestr("README.txt", b"hello\n")

    with open(pkg, "rb") as fh:
        hr = hashing.compute_block_hashes(fh, TEST_BLOCK_SIZE, "SHA256")

    hashes_xml = "\n".join(
        f'         <cdsm:Hash cdsm:block="{b}" cdsm:value="{v}"/>'
        for b, v in sorted(hr.block_values.items())
    )

    sha256_vendor = hashing.file_checksum(pkg, "sha256")

    manifest = f"""<?xml version="1.0" encoding="UTF-8"?>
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
         <cdsm:VendorChecksum>
            <cdsm:SHA256>{sha256_vendor}</cdsm:SHA256>
         </cdsm:VendorChecksum>
         <cdsm:VirusScanList>
            <cdsm:VirusScan>
               <cdsm:ScanVendor>McAfee</cdsm:ScanVendor>
               <cdsm:ScanVersion>VSE8.88</cdsm:ScanVersion>
               <cdsm:SignatureDate>2026-04-24T09:00:00Z</cdsm:SignatureDate>
               <cdsm:ScanResult>clean</cdsm:ScanResult>
            </cdsm:VirusScan>
         </cdsm:VirusScanList>
      </cdsm:CdsManifestAssertion>
    </tdf:StructuredStatement>
    <tdf:Binding>
      <tdf:Signer tdf:subject="CN=test" tdf:issuer="CN=test-ca"/>
      <tdf:SignatureValue tdf:signatureAlgorithm="SHA256withRSA" tdf:normalizationMethod="http://www.w3.org/2006/12/xml-c14n11">{base64.b64encode(b'fake-signature-bytes').decode()}</tdf:SignatureValue>
    </tdf:Binding>
  </tdf:Assertion>
  <tdf:ReferenceValuePayload tdf:uri="package.zip" tdf:mediaType="application/zip"/>
</tdf:TrustedDataObject>
"""
    man_path = os.path.join(out_dir, "manifest.xml")
    with open(man_path, "w", encoding="utf-8") as fh:
        fh.write(manifest)

    # A tampered package for negative testing (same name + extra bytes).
    bad_pkg = os.path.join(out_dir, "package_tampered.zip")
    with open(pkg, "rb") as src, open(bad_pkg, "wb") as dst:
        dst.write(src.read())
    with open(bad_pkg, "ab") as fh:
        fh.write(b"EXTRA-TAMPER-BYTES")

    print(f"package:   {pkg}")
    print(f"manifest:  {man_path}")
    print(f"tampered:  {bad_pkg}")
    print(f"blocks:    {hr.total_blocks}  blockSize(bytes): {hr.block_size}")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "/tmp/diode-fixture")
