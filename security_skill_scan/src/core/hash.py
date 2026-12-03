"""Directory hashing for skill scan (§10.4).

Computes a SHA-256 hash of an entire skill directory by concatenating
``(rel_path, \\0, content, \\0)`` for every readable file, sorted by relative path.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

_HASH_BLOCK_BYTES = 1 << 20


def compute_dir_hash(skill_path: Path) -> str:
    """Compute a deterministic SHA-256 hash for *skill_path*.

    Includes **all** readable files — regardless of extension — so that any
    content change in the skill directory produces a different hash.

    Sorting is done by the relative path string to ensure cross-platform
    determinism (the filesystem walk order is irrelevant).

    §coverage: symlink-escape files (resolved path outside *skill_path*) are
    NOT special-cased here — their link target string (from ``readlink``)
    contributes to the hash; the target's bytes are deliberately *not* read,
    so the hash covers exactly the files a scan can reach.  ``FileIntegrityStage``
    emits a critical finding for symlink escapes, so the hash layer does not
    need to defend.  Files are read in blocks rather than with a single
    ``read_bytes`` call so a large tree does not have to fit in memory; a file
    whose read fails part-way is skipped entirely instead of hashing a
    truncated prefix.
    """
    hasher = hashlib.sha256()

    for fpath in sorted(skill_path.rglob("*"), key=lambda p: str(p.relative_to(skill_path))):
        if not fpath.is_file():
            continue
        try:
            rel = str(fpath.relative_to(skill_path))
            # Hash into a copy so a failed read leaves no partial state while
            # the digest for a successful read is byte-identical to the
            # straight-through stream.
            candidate = hasher.copy()
            candidate.update(rel.encode("utf-8"))
            candidate.update(b"\0")
            if fpath.is_symlink():
                # Never follow a link: it can point outside the scan root (or
                # at a huge host file) and bypass the context builder's size
                # budget.  The link target string is enough to make the hash
                # change when the link changes.
                candidate.update(os.readlink(fpath).encode("utf-8"))
            else:
                with fpath.open("rb") as fh:
                    for block in iter(lambda: fh.read(_HASH_BLOCK_BYTES), b""):
                        candidate.update(block)
            candidate.update(b"\0")
        except (OSError, ValueError) as exc:
            logger.warning("skipping unreadable file %s: %s", fpath, exc)
            continue
        hasher = candidate

    return hasher.hexdigest()
