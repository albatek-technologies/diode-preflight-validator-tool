# diode-preflight container image
#
# Contains the preflight tool AND ClamAV (clamscan + freshclam), so a package can be
# scanned with the latest virus signatures and a manifest generated/validated in one
# self-contained image.
#
# Usage (see entrypoint.sh for details):
#   docker run --rm -v "$PWD:/work" <image> check --manifest /work/m.xml --package /work/p.zip
#   docker run --rm -v "$PWD:/work" <image> --update-db generate --package /work/p.zip ... --scan-with-clamav
#
# The ClamAV signature database lives at /var/lib/clamav. Mount a volume there to
# persist it across runs or to supply a pre-populated DB for airgapped use.

FROM python:3.12-slim AS base

# ClamAV (clamscan + freshclam) and build deps for lxml.
# ca-certificates is needed for freshclam's TLS downloads.
#
# `apt-get upgrade` pulls the latest security-patched versions of all base packages
# (incl. ClamAV's libxml2/libmspack deps) available in the Debian + debian-security
# repos at build time. Rebuilding automatically picks up fixes as Debian publishes
# them. NOTE: a CVE can only be fixed here once a patched package exists upstream;
# very recently disclosed CVEs may remain until Debian ships an update.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        clamav \
        clamav-freshclam \
        ca-certificates \
        libxml2 \
        libxslt1.1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Build stage for Python deps (keeps final image lean).
FROM base AS builder
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends gcc libxml2-dev libxslt1-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install ".[crypto]"

# Final image
FROM base
# Bring in the installed Python packages and console script.
COPY --from=builder /install /usr/local

# Stop the freshclam background daemon from auto-starting; we invoke it on demand.
RUN (getent passwd clamav >/dev/null || useradd -r -s /usr/sbin/nologin clamav) \
    && mkdir -p /var/lib/clamav \
    && chown -R clamav:clamav /var/lib/clamav

# Minimal freshclam config (the Debian package ships one, but make it explicit and
# point at the standard DB dir).
RUN printf 'DatabaseDirectory /var/lib/clamav\nDatabaseMirror database.clamav.net\n' \
    > /etc/clamav/freshclam.conf

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Work directory for user-mounted packages/manifests.
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["--help"]
