"""
File hashing utilities for evidence integrity verification.
"""

import hashlib
import os
from typing import Dict


def hash_file(filepath: str, algorithms: list = None) -> Dict[str, str]:
    """
    Compute multiple hash digests for a file.

    Args:
        filepath: Path to the file to hash
        algorithms: List of hash algorithms (default: md5, sha1, sha256)

    Returns:
        Dictionary of {algorithm: hex_digest}
    """
    if algorithms is None:
        algorithms = ["md5", "sha1", "sha256"]

    hashes = {alg: hashlib.new(alg) for alg in algorithms}

    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                for h in hashes.values():
                    h.update(chunk)
        return {alg: h.hexdigest() for alg, h in hashes.items()}
    except (IOError, OSError) as e:
        return {"error": str(e)}


def hash_string(data: str, algorithm: str = "sha256") -> str:
    """Compute hash of a string value."""
    h = hashlib.new(algorithm)
    h.update(data.encode("utf-8"))
    return h.hexdigest()


def verify_integrity(filepath: str, expected_sha256: str) -> bool:
    """Verify a file's SHA-256 hash matches an expected value."""
    result = hash_file(filepath, ["sha256"])
    return result.get("sha256", "") == expected_sha256
