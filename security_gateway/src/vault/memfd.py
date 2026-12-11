"""Keep key material in memory and hand a path to libraries that need one.

The etcd client takes filenames for its TLS material, not bytes, and it
may re-read them when it reconnects. Writing a temporary file would put
the private key on disk, so the bytes go into an anonymous ``memfd``
instead and the client is given ``/proc/self/fd/<fd>``.

The caller must keep the object alive for as long as the client may
reconnect; :class:`Memfd` closes the descriptor when it is closed.
"""

from __future__ import annotations

import os

from .errors import InvalidError

__all__ = ["Memfd"]


def _seal(fd: int) -> None:
    """Make the memfd read-only, when the platform supports seals."""
    try:
        import fcntl
    except ImportError:
        return
    add = getattr(fcntl, "F_ADD_SEALS", None)
    if add is None:
        return
    seals = (
        getattr(fcntl, "F_SEAL_WRITE", 0)
        | getattr(fcntl, "F_SEAL_SHRINK", 0)
        | getattr(fcntl, "F_SEAL_GROW", 0)
        | getattr(fcntl, "F_SEAL_SEAL", 0)
    )
    try:
        fcntl.fcntl(fd, add, seals)
    except OSError:
        # Sealing is a hardening step, not a requirement for the handoff.
        return


class Memfd:
    """A read-only anonymous file holding one secret."""

    def __init__(self, data: bytes, name: str) -> None:
        if not isinstance(data, bytes) or not data:
            raise InvalidError("vault: memfd material must be non-empty bytes")
        create = getattr(os, "memfd_create", None)
        if create is None:
            raise InvalidError(
                "vault: memfd_create is not available on this platform; "
                "the node key store cannot hand TLS material to etcd"
            )
        fd = -1
        try:
            fd = create(name, flags=getattr(os, "MFD_CLOEXEC", 0))
            os.write(fd, data)
            os.lseek(fd, 0, os.SEEK_SET)
            _seal(fd)
        except OSError as exc:
            if fd >= 0:
                os.close(fd)
            raise InvalidError(f"vault: create the in-memory {name}: {exc}") from exc
        self._fd = fd
        self._name = name
        self._closed = False

    @property
    def path(self) -> str:
        """The path the client should read."""
        if self._closed:
            raise InvalidError(f"vault: the in-memory {self._name} is closed")
        return f"/proc/self/fd/{self._fd}"

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            os.close(self._fd)
        except OSError:
            pass

    def __enter__(self) -> "Memfd":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
