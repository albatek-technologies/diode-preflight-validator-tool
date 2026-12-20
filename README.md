# AWS DIODE Preflight Validator Tool

A preflight validator for AWS Diode **Software Artifacts / Software Transfer** packages
bound for the classified high side (AWS Secret / Top Secret regions).

It checks, *before* you call `CreateTransfer`, that a package and its CDS manifest
will pass the Diode cross-domain guard — catching the failures that are expensive
or impossible to diagnose after a transfer has been submitted.

> **Disclaimer:** This is an independent project. It is not affiliated with, endorsed by, or
> sponsored by Amazon or Amazon Web Services. "AWS" and "Diode" are used only to describe
> the service this tool is designed to work with.

## System requirements

The tool runs on Linux, macOS, and Windows (WSL). Requirements depend on how you run
it and which features you use.

### Running from source (local install)

| Requirement | Version | Needed for |
|-------------|---------|------------|
| Python | 3.9 or newer | everything (the tool itself) |
| pip | recent | installing the package |
| `lxml` | ≥ 4.9 | XSD validation, XML handling (installed automatically) |
| `PyYAML` | ≥ 6.0 | reading `policy.yaml` (installed automatically) |
| `cryptography` | ≥ 41.0 | in-process signature verification — **optional**; install with `pip install -e ".[crypto]"` |

The core `check`, `generate`, and archive/hash logic need only Python plus `lxml` and
`PyYAML`. Everything else below is per-feature.

### Optional, per feature

| Feature | Extra requirement |
|---------|-------------------|
| `--scan-with-clamav` | **ClamAV** installed (`clamscan` on `PATH`, or pass `--clamscan-path`) with a signature database. Run `freshclam` to populate/update it. |
| `--public-cert` (in-process verify) | the `cryptography` extra (see above) |
| `--sign-with` / `--verify-with` | a separate Python interpreter with the **SDK signer's** dependencies (`boto3`, `json2xml`, `six`, `lxml`, `cryptography`), plus the extracted `pyManifestGeneratorSigner` (`generator-signer-cli`). KMS signing also needs AWS credentials for the signing key. |

> The SDK signer deps are **not** installed with this tool — they live in the signer's
> own environment, which you point at via `--signer-python` / `--verify-python`.

### Running via the container image

| Requirement | Notes |
|-------------|-------|
| Docker Engine / Docker CLI | 20.10+ (any recent Docker Desktop, Engine, or compatible runtime). The image bundles Python, the tool, ClamAV, and freshclam — nothing else to install. |
| `docker buildx` | only if you want a **multi-arch** image (ships with modern Docker) |
| Network access | for `freshclam` to download ClamAV signatures (not needed in airgapped mode with a pre-populated DB volume) |

No prebuilt image is published. You build it yourself from the `Dockerfile` (see [Build locally](#build-locally)).

### Installing the prerequisites

You only need the pieces for the way you intend to run the tool. Links go to the
official install docs; versions change, so prefer those over pinning commands here.

#### Quick prep with a package manager

If you already have a package manager installed, these one-shots install everything
the tool can use. Install only what you need — e.g. just Docker to run the container,
or just Python (+ ClamAV) to run from source.

**macOS — [Homebrew](https://brew.sh)** (assumes `brew` is installed):

```bash
# everything
brew install python@3.12 clamav awscli
brew install --cask docker     # Docker Desktop (CLI + Engine + buildx)

# then launch Docker Desktop once so the engine starts
open -a Docker
```

**Windows — [Chocolatey](https://chocolatey.org)** (assumes `choco` is installed; run
in an elevated/admin PowerShell):

```powershell
# everything
choco install -y python docker-desktop awscli clamav

# then start Docker Desktop from the Start menu once so the engine initializes
```

After installing, jump to **Verify** under each tool below to confirm it works, and to
[Install](#install) (source) or [Running via the container image](#running-via-the-container-image).

The per-tool sections below cover Linux and manual installs, plus verification and
first-run notes (e.g. ClamAV needs `freshclam` to download signatures before use).

#### Docker (for the container image)

**Docker Desktop** (macOS, Windows, or Linux — includes the Docker CLI, Engine, and
`buildx`):

- Download and install from <https://www.docker.com/products/docker-desktop/>, or:
- macOS (Homebrew): `brew install --cask docker` — then launch Docker Desktop once so
  the engine starts (`open -a Docker` on macOS).
- Windows (Chocolatey): `choco install -y docker-desktop` — then start Docker Desktop
  from the Start menu and enable the WSL 2 backend.

**Docker Engine + CLI only** (Linux servers / CI, no desktop GUI):

- Follow <https://docs.docker.com/engine/install/> for your distro. For example, on
  Debian/Ubuntu use Docker's `get.docker.com` convenience script or the apt repo per
  those docs, which install the `docker` CLI, Engine, and the `buildx`/`compose`
  plugins.

Verify: `docker version` should print both a Client and a Server version. If you see
"Cannot connect to the Docker daemon", the engine isn't running — start Docker Desktop
(or `sudo systemctl start docker` on Linux) and retry.

#### Python (for running from source)

- macOS (Homebrew): `brew install python@3.12`
- Windows (Chocolatey): `choco install -y python`
- Debian/Ubuntu: `sudo apt-get install python3 python3-venv python3-pip`
- Windows (manual): install from <https://www.python.org/downloads/> (check "Add to
  PATH"), or `winget install Python.Python.3.12`.

Verify: `python3 --version` reports 3.9 or newer.

#### ClamAV (only for `--scan-with-clamav` when running from source)

- macOS (Homebrew): `brew install clamav`
- Windows (Chocolatey): `choco install -y clamav`
- Debian/Ubuntu: `sudo apt-get install clamav clamav-freshclam`
- Windows (manual): see <https://docs.clamav.net/manual/Installing.html>

After install, download the signature database before first use:
`freshclam` (you may need a minimal `freshclam.conf` pointing `DatabaseMirror` at
`database.clamav.net`). The container image already bundles ClamAV + freshclam, so
this step is only for source installs.

## What it checks

Each check runs independently and is reported as **PASS / FAIL / WARN / SKIP** with a
precise reason. The overall exit code is non-zero if any check FAILs (WARN does not
fail the run unless `--strict`).

| # | Check | Source of truth |
|---|-------|-----------------|
| 1 | Manifest is well-formed XML | — |
| 2 | Manifest validates against the CDS XSD (`cdsmanifest.xsd`, or the signed `cdsmanifest_tdf.xsd`) | SDK `resources/software-artifacts/*.xsd` |
| 3 | Required fields present and within schema length/pattern/enum limits (Originator, Product, PayloadVersion, Arch, DESVersion, HashVerification, VirusScanList) | `cdsmanifest.xsd` |
| 4 | All virus-scan results are a passing value (`pass`/`clean`, case-insensitive) | `cdsmanifest.xsd` `ScanResultType` |
| 5 | Package block hashes recomputed from the real file match the manifest, using the **exact** Diode algorithm | SDK `pyManifestGeneratorSigner` |
| 6 | `totalHash` (hash-of-hashes) recomputed matches the manifest | same |
| 7 | `totalBlocks` / `blockSize` consistent with the actual file size | same |
| 8 | Vendor checksums (SHA256 required when the `VendorChecksum` block is present; MD5/SHA512 if present) match the package | `cdsmanifest.xsd` `VendorChecksumType` |
| 9 | Signed TDF structural validation: `TrustedDataObject` → `Assertion` → `Binding` → `Signer` + `SignatureValue` with a supported algorithm | `cdsmanifest_tdf.xsd` |
| 10 | *(optional)* Cryptographic signature verification against a supplied public cert/key | SDK signer |
| 11 | Archive structure report + policy: max directory depth, entry count, uncompressed size, nested-archive detection, container-image-tarball and .NET-assembly detection | **see note below** |
| 12 | Region sanity: source region is one Diode supports (`us-east-1`, `us-west-1`, `us-gov-west-1`, `us-isob-east-1`) | SDK API docs + Risk Acceptance doc |

### Note on archive depth / structure limits (check 11)

Every authoritative artifact shipped in the SDK was inspected — the XSDs, the API
model, all six PDF guides, and the Software Artifacts Risk Acceptance Agreement.
**None of them publishes a hard numeric limit** on archive directory depth, entry
count, or nesting for Software Artifacts packages. The Risk Acceptance doc defines
*what* may be transferred (vendor software, VMs, containers, open-source, code
libraries, binary blocks, patches, SDKs, images, docs) but no structural caps.

Because inventing a limit would produce false passes or false failures, the archive
checks are **advisory by default**: the tool measures and reports the real structure,
and only emits WARN on the advisory thresholds in `policy.yaml`. Those thresholds are
clearly labeled as *not official Diode limits*. When your program gives you the real
numbers (from your CDS guard config, onboarding package, or ISSM), set them in
`policy.yaml` and run with `--strict` to make them hard gates.

## Install

```bash
cd diode-preflight
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Dependencies: `lxml` (XSD validation) and `cryptography` (optional signature check).

### Run without activating the venv

A launcher at [`bin/diode-preflight`](./bin/diode-preflight) runs the tool from any
directory. On first run it creates the project `.venv` and installs the tool
automatically, so a fresh clone works with no setup:

```bash
./bin/diode-preflight check --manifest m.xml --package p.zip
```

To call it as just `diode-preflight` from anywhere, put `bin/` on your `PATH` or
symlink the launcher:

```bash
ln -s "$(pwd)/bin/diode-preflight" /usr/local/bin/diode-preflight
diode-preflight --help
```

### Desktop GUI

A Tkinter desktop GUI provides file pickers and a results view. Three tabs:

- **Check** — validate a manifest against a package, with colored PASS/FAIL/WARN results.
- **Generate** — build a `cdsmanifest` or (unsigned) TDF manifest, optionally running ClamAV.
- **Sign** — sign an unsigned TDF manifest by shelling out to the SDK's
  `pyManifestGeneratorSigner` (private/public key or KMS), mirroring the CLI signer flow.

```bash
./bin/diode-preflight-gui
```

The launcher sets up a Tk-capable virtualenv (`.venv-gui`) on first run. Tkinter ships
with Python, but some builds omit it; if the launcher can't find a Python with Tk,
install it:

- macOS (Homebrew): `brew install python-tk@3.13`
- Debian/Ubuntu: `sudo apt-get install python3-tk`

The **Sign** tab requires the extracted `generator-signer-cli` directory and a Python
interpreter that has the signer's dependencies (`boto3`, `json2xml`, `six`, `lxml`,
`cryptography`) — see the CLI signing section for details. Generate a TDF first
(Generate tab, format = tdf), then sign it on the Sign tab.

## Quick start

A typical end-to-end flow — scan the package, generate a signed manifest, then
preflight the pair before `CreateTransfer`:

```bash
# 1. Generate a manifest, scanning the package with ClamAV and signing in one step
diode-preflight generate \
  --package ./app.zip --out ./manifest.xml \
  --originator "AcmeCorp" --product "Acme Agent" \
  --payload-version 1.4.0 --arch x86_64 \
  --scan-with-clamav \
  --sign-with /path/to/generator-signer-cli \
  --signer-python /path/to/signer-venv/bin/python \
  --private-key signer.key --public-cert-sign signer.pem

# 2. Preflight the package against its manifest (authoritative signature check,
#    plus the planned transfer regions)
diode-preflight check \
  --manifest ./manifest.xml --package ./app.zip \
  --public-cert signer.pem \
  --verify-with /path/to/generator-signer-cli \
  --verify-python /path/to/signer-venv/bin/python \
  --source-region us-east-1 --destination-region us-isob-east-1

# 3. In CI: machine-readable output, fail on advisory warnings too
diode-preflight check --manifest ./manifest.xml --package ./app.zip --json --strict
echo "exit code: $?"   # 0 = all pass, 1 = fail/strict-warn, 2 = usage/IO error
```

Every flag used above is explained in the sections below. Run `diode-preflight
--help`, `diode-preflight check --help`, or `diode-preflight generate --help` for the
full list.

## Usage

```bash
# Validate a signed manifest against its package
diode-preflight check \
  --manifest path/to/manifest.xml \
  --package  path/to/package.zip

# Point at the SDK's bundled XSDs explicitly (otherwise auto-discovered)
diode-preflight check \
  --manifest manifest.xml --package app.zip \
  --xsd-dir /path/to/AWS_Diode_SDK.../resources/software-artifacts

# Also verify the cryptographic signature
diode-preflight check --manifest m.xml --package p.zip \
  --public-cert signer.pem

# Machine-readable output for CI
diode-preflight check --manifest m.xml --package p.zip --json

# Treat advisory WARNs (e.g. archive depth) as failures
diode-preflight check --manifest m.xml --package p.zip --strict
```

Exit codes: `0` all checks passed (WARN allowed), `1` one or more FAIL (or WARN under
`--strict`), `2` usage/IO error.

### Generating a manifest

`generate` builds a schema-valid CDS manifest from a package, computing the block
hashes with the **exact same algorithm** `check` verifies against — so a manifest it
produces passes its own `check`.

```bash
# Bare (unsigned) cdsmanifest
diode-preflight generate \
  --package app.zip --out manifest.xml \
  --originator "AcmeCorp" --product "Acme Agent" \
  --payload-version 1.4.0 --arch x86_64 \
  --virus-scan "McAfee,VSE8.88,2026-04-24T09:00:00Z,clean"

# TDF wrapper with an empty signature placeholder, ready for the official signer
diode-preflight generate \
  --package app.zip --out manifest_tdf.xml --format tdf \
  --originator "AcmeCorp" --product "Acme Agent" \
  --payload-version 1.4.0 --arch x86_64 \
  --virus-scan "Defender,1.401,2026-04-24T09:00:00Z,clean"
```

`--virus-scan vendor,version,date,result` is repeatable (`result` must be
`pass`/`clean`). Other options: `--block-size {128,256,512}`,
`--hash-type {SHA256,SHA384,SHA512}`, `--cpe`, `--routing`, `--workflow-id`,
`--userkey`, `--no-vendor-checksum`, and (for `tdf`) `--payload-uri`, `--media-type`,
`--signature-algorithm`. Writes to `--out`, or stdout if omitted.

At least one virus-scan entry is required — supplied either by `--virus-scan` or by
`--scan-with-clamav` (below), or both.

#### Real virus scans with ClamAV (`--scan-with-clamav`)

Instead of hand-typing a scan entry (which goes stale and asserts a scan that may not
have happened), let the tool run ClamAV and record what actually scanned the package:

```bash
diode-preflight generate \
  --package app.zip --out manifest.xml \
  --originator "AcmeCorp" --product "Acme Agent" \
  --payload-version 1.4.0 --arch x86_64 \
  --scan-with-clamav
```

This runs `clamscan` on the package and writes a `VirusScan` entry with:

- `ScanVendor` = `ClamAV`
- `ScanVersion` = the **currently installed** engine and signature-DB version, e.g.
  `1.5.4-28174` (read live from `clamscan --version`, so it is always current)
- `SignatureDate` = the scan timestamp (UTC)
- `ScanResult` = `clean`

**Safety:** if ClamAV finds anything, or cannot run, the command fails with a non-zero
exit and writes **no manifest** — a non-clean package can never produce a passing
scan entry. Options: `--clamscan-path` (binary location) and `--clamav-database`
(signature DB dir, passed to `clamscan --database`). Requires ClamAV installed with an
up-to-date database (run `freshclam` to update).

> The recorded `ScanVersion` uses `-` to join engine and signature-DB version (e.g.
> `1.5.4-28174`) and is truncated to 20 chars, because the schema's `ScanVersionType`
> allows only `[a-zA-Z0-9.-]` up to length 20.

> **By itself this command does NOT sign.** Signing needs private keys / KMS / CAC.
> Without `--sign-with` (below), the `tdf` output carries an empty `SignatureValue`
> placeholder and `check` will (correctly) FAIL its TDF-structure check until signed.

#### Signing in one step (`--sign-with`)

`generate` can shell out to the SDK's official `pyManifestGeneratorSigner` to produce
a fully signed manifest in one step. This tool does **not** reimplement signing — it
orchestrates the SDK signer as a subprocess and verifies the result.

```bash
diode-preflight generate \
  --package app.zip --out signed_manifest.xml \
  --originator "AcmeCorp" --product "Acme Agent" \
  --payload-version 1.4.0 --arch x86_64 \
  --virus-scan "McAfee,VSE8.88,2026-04-24T09:00:00Z,clean" \
  --sign-with /path/to/generator-signer-cli \
  --signer-python /path/to/signer-venv/bin/python \
  --private-key signer.key --public-cert-sign signer.pem
```

- `--sign-with` forces `--format tdf` and omits the placeholder Binding (the signer
  adds its own), so the signed result has exactly one Binding.
- `--signer-method {priv-pub,kms}` (default `priv-pub`). For KMS use `--kms-arn`
  (and optional `--signer-issuer` / `--signer-subject`).
- `--signer-python` **must** point at an interpreter that has the SDK signer's
  dependencies installed (`boto3`, `json2xml`, `six`, `lxml`, `cryptography`). The
  preflight's own venv usually will not have them.
- `--signer-region` sets the AWS region passed to the signer (default `us-east-1`).

### Verifying a signed manifest

The SDK signer signs a **non-standard, namespace-stripped canonical form**.
Reproducing it exactly in-process is brittle, so:

- `check --public-cert cert.pem` alone does a best-effort in-process verify and
  reports **WARN** (not FAIL) if it cannot confirm — because a FAIL might be a false
  negative against the SDK's canonicalization.
- `check --public-cert cert.pem --verify-with /path/to/generator-signer-cli
  --verify-python /path/to/signer-venv/bin/python` delegates to the SDK's own
  `validateManifest.py` for an **authoritative** PASS/FAIL.

## Native installer (macOS)

A macOS app bundle + `.pkg` installer can be built for distribution to machines
without a Python setup. The installer drops **Rob's DIODE Preflight.app** into
`/Applications`, launchable from Finder/Launchpad.

```bash
# one-time: build venv with a Tk-capable Python 3.13 + PyInstaller
python3.13 -m venv .venv-build
.venv-build/bin/pip install -e ".[crypto]" pyinstaller

# build the .app and .pkg
./installer/macos/build-installer.sh
# -> dist/Rob's DIODE Preflight.app
# -> dist/RobsDiodePreflight-<version>.pkg
```

Install the `.pkg` by double-clicking or `sudo installer -pkg <pkg> -target /`.

Notes:
- **ClamAV is not bundled.** The app's core (check / generate / sign) runs standalone;
  `--scan-with-clamav` requires ClamAV installed separately on the machine.
- **Unsigned / not notarized.** Gatekeeper warns on first open — right-click the
  `.pkg`/app and choose Open, or clear quarantine with
  `xattr -dr com.apple.quarantine <path>`. Code-signing + notarization requires an
  Apple Developer ID.
- **Windows / Linux installers** aren't produced here (they need those OSes). The same
  app can be packaged with PyInstaller + Inno Setup (`.exe`) on Windows or
  `fpm`/`dpkg-deb` (`.deb`/`.rpm`) on Linux.

## Running via the container image

A container image lets you scan and validate without installing the tool's dependencies locally.
No prebuilt image is published; you build one yourself from the `Dockerfile` (full, with ClamAV)
or `Dockerfile.slim` (no ClamAV). Both build for your host's architecture by default. Two variants:

| Tag | ClamAV | `--scan-with-clamav` | Notes |
|-----|--------|----------------------|-------|
| `full` (`Dockerfile`) | yes | works in-container | bundles `clamscan` + `freshclam`; carries ClamAV's OS deps (`libxml2`, `libmspack`) and their CVEs — see [Security](#security) |
| `slim` (`Dockerfile.slim`) | no | not available | no ClamAV, so **no `libxml2`/`libmspack` system packages** and none of their CVEs; provide a scan entry via `--virus-scan` (scan on the host) |

### Build locally

```bash
docker build -t diode-preflight:local .                       # full (with ClamAV)
docker build -f Dockerfile.slim -t diode-preflight:slim .     # slim (no ClamAV)

# optional: multi-arch build (needs docker buildx)
docker buildx build --platform linux/amd64,linux/arm64 -t diode-preflight:local .
```

### Run

Mount your working directory at `/work`; paths you pass to the tool are inside the
container. Everything after the image name is passed straight to `diode-preflight`.

```bash
IMAGE="diode-preflight:local"   # or diode-preflight:slim

# check a manifest + package
docker run --rm -v "$PWD:/work" "$IMAGE" \
  check --manifest /work/manifest.xml --package /work/app.zip

# generate with a fresh ClamAV scan — the leading --update-db runs freshclam first,
# and the volume persists the signature DB across runs (otherwise it re-downloads)
docker run --rm \
  -v "$PWD:/work" \
  -v diode-clamdb:/var/lib/clamav \
  "$IMAGE" \
  --update-db generate \
    --package /work/app.zip --out /work/manifest.xml \
    --originator "AcmeCorp" --product "Acme Agent" \
    --payload-version 1.4.0 --arch x86_64 \
    --scan-with-clamav

# airgapped: skip the network update and use a pre-populated DB volume
docker run --rm -v "$PWD:/work" -v diode-clamdb:/var/lib/clamav "$IMAGE" \
  generate --package /work/app.zip --out /work/manifest.xml \
    --originator "AcmeCorp" --product "Acme Agent" \
    --payload-version 1.4.0 --arch x86_64 --scan-with-clamav
```

Container-only knobs (environment variables): `DIODE_UPDATE_DB=1` runs freshclam
without the `--update-db` flag; `DIODE_REQUIRE_DB_UPDATE=1` makes a failed update
fatal (default is best-effort — continue with the existing DB). The DB directory is
`/var/lib/clamav`; mount a volume there to persist or supply signatures.

## Security

Image scanners may report CVEs against ClamAV's OS dependencies (`libxml2`,
`libmspack`) in the **full** container image. These are base-image/OS-dependency
issues, not flaws in this tool's code, and are remediated by rebuilding once Debian
publishes patched packages (rebuild the image to pick them up).

If you don't need in-container virus scanning, use the **slim** image (`Dockerfile.slim`) — it ships
without ClamAV, so it has no `libxml2`/`libmspack` system packages and is clean of
their CVEs. See [SECURITY.md](./SECURITY.md) for details.

## The block-hash algorithm

Replicated exactly from the SDK's `pyManifestGeneratorSigner`:

- `blockSize` is 128 / 256 / 512 MiB (`N * 1024 * 1024`).
- The file is read sequentially in `blockSize` chunks; blocks are **1-indexed**.
- Each block's value = `SHAxxx(block_bytes).hexdigest()`.
- `totalHash` = `SHAxxx( concat(all block hex digests in order).encode('utf-8') ).hexdigest()`
  — a hash *of the hex digest strings*, not of the raw file.
- `totalBlocks` = number of blocks.

`hashType` may be `SHA256`, `SHA384`, or `SHA512`.
