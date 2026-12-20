"""Diode block-hash computation.

This is an exact replication of the algorithm in the SDK's
``pyManifestGeneratorSigner`` (CDSManifest/AwsCdsManifest.py), so that recomputed
hashes match what the Diode guard expects:

* ``blockSize`` is 128 / 256 / 512 MiB -> N * 1024 * 1024 bytes.
* The file is read sequentially in ``blockSize`` byte chunks; blocks are 1-indexed.
* Each block value = SHAxxx(block_bytes).hexdigest().
* ``totalHash`` = SHAxxx( "".join(block_hex_digests).encode("utf-8") ).hexdigest()
  -- i.e. a hash of the concatenated hex-digest *strings*, not of the raw bytes.
* ``totalBlocks`` = number of blocks.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import BinaryIO, Callable

SUPPORTED_HASH_ALGORITHMS = ("SHA256", "SHA384", "SHA512")

# human form (MiB) -> actual byte size, matching __block_size_from_human_form
BLOCK_SIZE_HUMAN_TO_BYTES = {
    "128": 134217728,
    "256": 268435456,
    "512": 536870912,
}
# reverse map for reporting
BLOCK_SIZE_BYTES_TO_HUMAN = {v: k for k, v in BLOCK_SIZE_HUMAN_TO_BYTES.items()}

_HASHERS: dict[str, Callable[[], "hashlib._Hash"]] = {
    "SHA256": hashlib.sha256,
    "SHA384": hashlib.sha384,
    "SHA512": hashlib.sha512,
}


@dataclasses.dataclass
class HashResult:
    block_size: int
    hash_type: str
    total_blocks: int
    total_hash: str
    block_values: dict[int, str]  # 1-indexed block number -> hex digest


def compute_hash(data: bytes, hash_algorithm: str = "SHA256") -> str:
    """Return the hex digest of ``data`` for the given algorithm."""
    try:
        hasher = _HASHERS[hash_algorithm]()
    except KeyError as exc:
        raise ValueError(
            f"hash algorithm must be one of {SUPPORTED_HASH_ALGORITHMS}, got {hash_algorithm!r}"
        ) from exc
    hasher.update(data)
    return hasher.hexdigest()


def block_size_bytes(human_form: int | str) -> int:
    """Map a human block size (128/256/512 MiB) to its byte count."""
    try:
        return BLOCK_SIZE_HUMAN_TO_BYTES[str(human_form)]
    except KeyError as exc:
        raise ValueError(
            f"block size must be one of 128, 256, or 512 (MiB); got {human_form!r}"
        ) from exc


def compute_block_hashes(
    stream: BinaryIO,
    block_size: int,
    hash_algorithm: str = "SHA256",
) -> HashResult:
    """Compute block hashes and total hash over ``stream``.

    ``block_size`` is in bytes (already resolved, e.g. 268435456 for 256 MiB).
    """
    if hash_algorithm not in SUPPORTED_HASH_ALGORITHMS:
        raise ValueError(
            f"hash algorithm must be one of {SUPPORTED_HASH_ALGORITHMS}, got {hash_algorithm!r}"
        )
    if block_size <= 0:
        raise ValueError(f"block_size must be positive, got {block_size}")

    block_values: dict[int, str] = {}
    total_hash_accumulator = ""
    numblocks = 0

    chunk = stream.read(block_size)
    while chunk:
        numblocks += 1
        digest = compute_hash(chunk, hash_algorithm)
        block_values[numblocks] = digest
        total_hash_accumulator += digest
        chunk = stream.read(block_size)

    total_hash = compute_hash(total_hash_accumulator.encode("utf-8"), hash_algorithm)

    return HashResult(
        block_size=block_size,
        hash_type=hash_algorithm,
        total_blocks=numblocks,
        total_hash=total_hash,
        block_values=block_values,
    )


def recompute_total_hash(block_values_in_order: list[str], hash_algorithm: str) -> str:
    """Recompute totalHash from manifest block hash values (hash-of-hashes)."""
    return compute_hash("".join(block_values_in_order).encode("utf-8"), hash_algorithm)


def file_checksum(path: str, algorithm: str) -> str:
    """Plain whole-file checksum (for VendorChecksum verification)."""
    from .pathsafe import sanitize_existing_file

    algo = algorithm.lower()
    if algo not in ("md5", "sha256", "sha512"):
        raise ValueError(f"unsupported checksum algorithm {algorithm!r}")
    safe_path = sanitize_existing_file(path, "package")
    hasher = hashlib.new(algo)
    with open(safe_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()
