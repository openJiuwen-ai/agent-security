"""The node identity, persisted beside the store's data.

A cluster node's identity is the node id plus the keypair it answers
handover requests under. The keypair is provisioned; the node id is the
data directory's, because losing the data directory already means the
node lost its records and its key material. Keeping the id in a file
means an operator no longer has to invent one and keep it in step with
the directory.

The file is written once, on the first open that needs it. An existing
data directory that predates the file is seeded from the configured
node id (when there is one) so its mode fingerprint does not change.
"""

from __future__ import annotations

import os
import uuid

from .errors import InvalidError
from .mode import initialization_lock

__all__ = ["NODE_ID_FILE", "load_or_create_node_id", "validate_node_id"]

#: The file inside the data directory that holds the node id.
NODE_ID_FILE = "node-id"


def validate_node_id(value: str) -> str:
    """Refuse an id that cannot safely be an etcd key or a file's text."""
    if not isinstance(value, str) or not value:
        raise InvalidError("vault: the node id must be a non-empty string")
    if "/" in value or any(ch.isspace() for ch in value) or value in (".", ".."):
        raise InvalidError(
            f"vault: node id {value!r} must not contain '/' or whitespace"
        )
    return value


def load_or_create_node_id(data_dir: str, *, seed: str = "") -> str:
    """Read ``<data_dir>/node-id``, creating it from ``seed`` or a UUID.

    ``seed`` is the node id the operator used to configure. It is used
    only when the file does not exist yet, and only so a data directory
    created before this file existed keeps the same identity.
    """
    path = os.path.join(data_dir, NODE_ID_FILE)
    # Serialize read-or-create with the data directory's init lock: two
    # processes first-opening the same directory must agree on the id
    # before either computes the mode fingerprint.
    try:
        with initialization_lock(data_dir):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    value = handle.read().strip()
            except FileNotFoundError:
                value = ""
            except OSError as exc:
                raise InvalidError(
                    f"vault: read the node id {path!r}: {exc}"
                ) from exc

            if value:
                return validate_node_id(value)

            value = validate_node_id((seed or "").strip() or str(uuid.uuid4()))
            _write_node_id(path, value)
            return value
    except OSError as exc:
        raise InvalidError(f"vault: lock the data directory for the node id: {exc}") from exc


def _write_node_id(path: str, value: str) -> None:
    """Write the id atomically, with the permissions of key material."""
    directory = os.path.dirname(path) or "."
    temporary = os.path.join(directory, f".{NODE_ID_FILE}.{os.getpid()}.tmp")
    fd = -1
    try:
        fd = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        os.write(fd, value.encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
    except OSError as exc:
        raise InvalidError(f"vault: write the node id {path!r}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
