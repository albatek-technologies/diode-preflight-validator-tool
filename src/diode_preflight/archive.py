"""Analyze a package archive's structure without extracting to disk.

Supports .zip, .tar, .tar.gz/.tgz, .tar.bz2, .tar.xz. Computes directory depth,
entry counts, uncompressed sizes, compression ratio, and detects nested archives,
container-image tarballs (Docker/OCI), and .NET assemblies.
"""

from __future__ import annotations

import dataclasses
import io
import os
import posixpath
import tarfile
import zipfile
from typing import Optional

ARCHIVE_EXTENSIONS = (
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".gz",
    ".jar",  # jars are zips
    ".war",
    ".nupkg",  # nupkg is a zip
)

DOTNET_EXTENSIONS = (".dll", ".nupkg", ".exe")


@dataclasses.dataclass
class EntryInfo:
    name: str
    is_dir: bool
    size: int  # uncompressed, bytes
    compressed_size: int  # bytes (0/unknown for tar)
    depth: int  # directory nesting depth of this entry


@dataclasses.dataclass
class ArchiveAnalysis:
    kind: str  # "zip" | "tar" | "unknown"
    entry_count: int
    file_count: int
    dir_count: int
    max_depth: int
    total_uncompressed: int
    total_compressed: int
    largest_entry: int
    nested_archives: list[str]
    max_depth_with_nesting: Optional[int]
    is_container_image: bool
    container_image_kind: Optional[str]  # "docker" | "oci" | None
    dotnet_assemblies: list[str]
    flagged_entries: dict[str, list[str]]  # extension -> names
    error: Optional[str] = None


def _depth_of(name: str) -> int:
    """Directory nesting depth of a POSIX archive path.

    'a' -> 0, 'a/b' -> 1, 'a/b/c.txt' -> 2 (depth = number of '/' separators in
    the path to the entry, counting intermediate directories).
    """
    norm = name.strip("/")
    if not norm:
        return 0
    return norm.count("/")


def _ext(name: str) -> str:
    base = posixpath.basename(name.rstrip("/")).lower()
    # handle double extensions like .tar.gz
    for de in (".tar.gz", ".tar.bz2", ".tar.xz"):
        if base.endswith(de):
            return de
    _, ext = posixpath.splitext(base)
    return ext


def _is_archive_name(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(e) for e in ARCHIVE_EXTENSIONS)


def analyze(path: str, flag_extensions: list[str]) -> ArchiveAnalysis:
    from .pathsafe import sanitize_existing_file, UnsafePathError

    try:
        safe_path = sanitize_existing_file(path, "package")
    except UnsafePathError as exc:
        return _empty("unknown", error=str(exc))
    try:
        if zipfile.is_zipfile(safe_path):
            return _analyze_zip(safe_path, flag_extensions)
        if tarfile.is_tarfile(safe_path):
            return _analyze_tar(safe_path, flag_extensions)
    except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
        return _empty("unknown", error=f"could not open archive: {exc}")
    return _empty("unknown", error="not a recognized zip or tar archive")


def _empty(kind: str, error: Optional[str] = None) -> ArchiveAnalysis:
    return ArchiveAnalysis(
        kind=kind,
        entry_count=0,
        file_count=0,
        dir_count=0,
        max_depth=0,
        total_uncompressed=0,
        total_compressed=0,
        largest_entry=0,
        nested_archives=[],
        max_depth_with_nesting=None,
        is_container_image=False,
        container_image_kind=None,
        dotnet_assemblies=[],
        flagged_entries={},
        error=error,
    )


def _finish(kind, entries, names, flag_extensions) -> ArchiveAnalysis:
    file_count = sum(1 for e in entries if not e.is_dir)
    dir_count = sum(1 for e in entries if e.is_dir)
    max_depth = max((e.depth for e in entries), default=0)
    total_unc = sum(e.size for e in entries if not e.is_dir)
    total_comp = sum(e.compressed_size for e in entries if not e.is_dir)
    largest = max((e.size for e in entries if not e.is_dir), default=0)

    nested = [e.name for e in entries if not e.is_dir and _is_archive_name(e.name)]

    nameset = set(names)
    is_container, cik = _detect_container(nameset)

    dotnet = [
        e.name for e in entries if not e.is_dir and _ext(e.name) in DOTNET_EXTENSIONS
    ]

    flagged: dict[str, list[str]] = {}
    flagset = {f.lower() for f in flag_extensions}
    for e in entries:
        if e.is_dir:
            continue
        ext = _ext(e.name)
        if ext in flagset:
            flagged.setdefault(ext, []).append(e.name)

    # Depth accounting for nested archives: we cannot cheaply recurse into every
    # nested tar without reading it, so "with nesting" reports the deepest nested
    # archive's own path depth + 1 as a conservative floor indicator. The report
    # policy decides how to treat this.
    max_depth_with_nesting = max_depth
    if nested:
        max_depth_with_nesting = max(max_depth, max(_depth_of(n) for n in nested) + 1)

    return ArchiveAnalysis(
        kind=kind,
        entry_count=len(entries),
        file_count=file_count,
        dir_count=dir_count,
        max_depth=max_depth,
        total_uncompressed=total_unc,
        total_compressed=total_comp,
        largest_entry=largest,
        nested_archives=nested,
        max_depth_with_nesting=max_depth_with_nesting,
        is_container_image=is_container,
        container_image_kind=cik,
        dotnet_assemblies=dotnet,
        flagged_entries=flagged,
    )


def _detect_container(names: set[str]):
    def _norm(n: str) -> str:
        n = n.lower().strip("/")
        if n.startswith("./"):
            n = n[2:]
        return n

    lowered = {_norm(n) for n in names}
    # Docker image tarball: manifest.json at root + layer tars + a config json.
    has_manifest = any(n == "manifest.json" for n in lowered)
    has_layers = any(n.endswith("/layer.tar") or n.endswith("layer.tar") for n in lowered)
    has_repositories = any(n == "repositories" for n in lowered)
    if has_manifest and (has_layers or has_repositories):
        return True, "docker"
    # OCI layout: oci-layout + index.json + blobs/sha256/*
    has_oci_layout = any(n == "oci-layout" for n in lowered)
    has_index = any(n == "index.json" for n in lowered)
    has_blobs = any(n.startswith("blobs/sha256/") for n in lowered)
    if has_oci_layout and has_index and has_blobs:
        return True, "oci"
    # weaker OCI signal
    if has_index and has_blobs:
        return True, "oci"
    return False, None


def _analyze_zip(path: str, flag_extensions: list[str]) -> ArchiveAnalysis:
    entries: list[EntryInfo] = []
    names: list[str] = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            name = info.filename
            names.append(name)
            is_dir = name.endswith("/") or info.is_dir()
            entries.append(
                EntryInfo(
                    name=name,
                    is_dir=is_dir,
                    size=info.file_size,
                    compressed_size=info.compress_size,
                    depth=_depth_of(name),
                )
            )
    return _finish("zip", entries, names, flag_extensions)


def _analyze_tar(path: str, flag_extensions: list[str]) -> ArchiveAnalysis:
    entries: list[EntryInfo] = []
    names: list[str] = []
    with tarfile.open(path) as tf:
        for member in tf.getmembers():
            name = member.name
            names.append(name)
            is_dir = member.isdir()
            entries.append(
                EntryInfo(
                    name=name,
                    is_dir=is_dir,
                    size=member.size if not is_dir else 0,
                    compressed_size=0,  # tar members have no per-entry compressed size
                    depth=_depth_of(name),
                )
            )
    return _finish("tar", entries, names, flag_extensions)
