# Security

## Reporting

Please report security issues via a GitHub issue on this repository, or to the
maintainer listed in `pyproject.toml`.

## Container image CVEs (ClamAV OS dependencies)

The container image bundles **ClamAV** so packages can be virus-scanned. ClamAV
depends on Debian system libraries — notably `libxml2` and `libmspack` — and image
scanners (Trivy, Grype, Docker Scout, etc.) may report CVEs against those packages.

**These are operating-system dependency CVEs, not vulnerabilities in this tool's
code.** The Python application itself does not call the system `libxml2`: the `lxml`
dependency bundles its own libxml2 inside its wheel. The system `libxml2`/`libmspack`
are present only because ClamAV links against them.

### Why some CVEs may persist

A base-image CVE can only be remediated once the upstream distribution publishes a
patched package. For recently disclosed CVEs, the fixed Debian package may not exist
yet — in that case no image build can clear the finding until Debian ships an update
(e.g. a new `debXXuY` revision). As of the last image build, the latest `libxml2`
available in Debian trixie (`deb13u3`) was still the version flagged by scanners for
several recent CVEs, with no fixed package yet released.

### How the image mitigates and remediates

- The `Dockerfile` runs `apt-get update && apt-get upgrade -y` at build time, so each
  rebuild pulls the latest security-patched packages from Debian + debian-security.
- **To remediate once upstream fixes land, simply rebuild the image:**

  ```bash
  docker build --no-cache -t diode-preflight:local .
  ```

  No Dockerfile change is needed; the upgrade step picks up new package versions
  automatically.

### Reducing exposure further

- **Use the slim image.** Build the ClamAV-free variant from `Dockerfile.slim`
  (`docker build -f Dockerfile.slim -t diode-preflight:slim .`). It omits ClamAV, so
  it carries **no `libxml2`/`libmspack` system packages** and is clean of their CVEs.
  The tool's own XML handling uses the libxml2 bundled in the `lxml` wheel. Trade-off:
  `--scan-with-clamav` is unavailable there — scan on the host and pass the result via
  `--virus-scan`.
- Or run the tool from source (`pip install -e .`), which has no system XML/ClamAV
  dependencies either.
- For airgapped/high-side use, scan the image with your accredited scanner and apply
  your program's risk-acceptance process to any residual OS-dependency CVEs.
