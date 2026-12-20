"""Load the archive-structure / region policy."""

from __future__ import annotations

import dataclasses
import os
from typing import Optional

import yaml

# Defaults mirror policy.yaml. These archive thresholds are ADVISORY -- no official
# Diode numeric limit is published anywhere in the SDK or governance docs.
DEFAULT_POLICY = {
    "archive": {
        "max_directory_depth": 10,
        "max_entry_count": 100000,
        "max_uncompressed_bytes": 53687091200,
        "max_single_entry_bytes": 10737418240,
        "max_compression_ratio": 1000,
        "nested_archive_policy": "report",
        "max_archive_nesting": 3,
        "allowed_extensions": [],
        "flag_extensions": [
            ".exe", ".dll", ".so", ".dylib", ".bin", ".sh", ".ps1", ".bat",
        ],
    },
    "regions": {
        "allowed_source_regions": [
            "us-east-1", "us-west-1", "us-gov-west-1", "us-isob-east-1",
        ],
        "allowed_destination_regions": ["us-isob-east-1", "us-iso-east-1"],
    },
}


@dataclasses.dataclass
class ArchivePolicy:
    max_directory_depth: int
    max_entry_count: int
    max_uncompressed_bytes: int
    max_single_entry_bytes: int
    max_compression_ratio: int
    nested_archive_policy: str
    max_archive_nesting: int
    allowed_extensions: list[str]
    flag_extensions: list[str]


@dataclasses.dataclass
class RegionPolicy:
    allowed_source_regions: list[str]
    allowed_destination_regions: list[str]


@dataclasses.dataclass
class Policy:
    archive: ArchivePolicy
    regions: RegionPolicy


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_policy(path: Optional[str] = None) -> Policy:
    from .pathsafe import sanitize_existing_file, UnsafePathError

    data = DEFAULT_POLICY
    if path:
        try:
            safe_path = sanitize_existing_file(path, "policy file")
        except UnsafePathError as exc:
            raise FileNotFoundError(str(exc)) from exc
        with open(safe_path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        data = _merge(DEFAULT_POLICY, loaded)

    a = data["archive"]
    r = data["regions"]
    return Policy(
        archive=ArchivePolicy(
            max_directory_depth=int(a["max_directory_depth"]),
            max_entry_count=int(a["max_entry_count"]),
            max_uncompressed_bytes=int(a["max_uncompressed_bytes"]),
            max_single_entry_bytes=int(a["max_single_entry_bytes"]),
            max_compression_ratio=int(a["max_compression_ratio"]),
            nested_archive_policy=str(a["nested_archive_policy"]),
            max_archive_nesting=int(a["max_archive_nesting"]),
            allowed_extensions=list(a.get("allowed_extensions") or []),
            flag_extensions=list(a.get("flag_extensions") or []),
        ),
        regions=RegionPolicy(
            allowed_source_regions=list(r["allowed_source_regions"]),
            allowed_destination_regions=list(r["allowed_destination_regions"]),
        ),
    )
