# pylint: disable=duplicate-code
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# pylint: disable=protected-access,too-few-public-methods
"""Tests for the daemon-native file search fast path.

On Linux the ``/search`` API used to fall back to an in-sandbox
``python3 -S -c`` helper even though ``list_dir`` was already served by the
daemon. These tests pin the native replacement: walker semantics (name vs
relative path, excludes, ordering, limits), the request dispatch, and the
``ProcessRuntime`` IPC client that talks to it.
"""

from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from jiuwenbox.server.runtime import process as process_runtime
from jiuwenbox.server.runtime.base import RuntimeFileOpResult
from jiuwenbox.server.runtime.errors import (
    LimitExceededError,
    RequestFormatError,
    RuntimeUnavailableError,
)
from jiuwenbox.server.sandbox_manager import SandboxManager
from jiuwenbox.supervisor import sandbox_daemon as daemon

linux_only = pytest.mark.skipif(
    sys.platform != "linux",
    reason="daemon IPC uses AF_UNIX; the daemon only runs on Linux",
)


def _tree(root: Path) -> None:
    """Create the small directory tree used by the walker tests."""
    (root / "sub" / "nested").mkdir(parents=True)
    (root / "a.log").write_text("a", encoding="utf-8")
    (root / "sub" / "b.log").write_text("bb", encoding="utf-8")
    (root / "sub" / "nested" / "c.txt").write_text("ccc", encoding="utf-8")
    (root / "other.md").write_text("dddd", encoding="utf-8")


def _names(items: list[dict[str, object]]) -> list[str]:
    """Return the names of search items in traversal-independent form."""
    return [str(item["name"]) for item in items]


def test_search_matches_name_and_relative_path(tmp_path: Path) -> None:
    """Patterns match both the base name and the path relative to root."""
    _tree(tmp_path)

    by_name = daemon._search_files_entries(str(tmp_path), patterns=["*.log"])
    assert _names(by_name) == ["a.log", "b.log"]

    by_rel = daemon._search_files_entries(str(tmp_path), patterns=["sub/*.txt"])
    assert _names(by_rel) == ["c.txt"]


def test_search_excludes_patterns(tmp_path: Path) -> None:
    """Exclude patterns remove matches by name and relative path."""
    _tree(tmp_path)

    items = daemon._search_files_entries(
        str(tmp_path), patterns=["*.log"], exclude_patterns=["b.log"],
    )
    assert _names(items) == ["a.log"]


def test_search_result_shape_and_order(tmp_path: Path) -> None:
    """Items expose the documented fields and are sorted by path."""
    _tree(tmp_path)

    items = daemon._search_files_entries(str(tmp_path), patterns=["*"])
    assert [item["path"] for item in items] == sorted(
        str(item["path"]) for item in items
    )
    assert all(item["is_directory"] is False for item in items)
    log = next(item for item in items if item["name"] == "a.log")
    assert log["size"] == 1
    assert log["type"] == ".log"
    assert isinstance(log["modified_time"], str)


def test_search_missing_root_raises(tmp_path: Path) -> None:
    """A missing root raises FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        daemon._search_files_entries(str(tmp_path / "missing"), patterns=["*"])


def test_search_non_directory_raises(tmp_path: Path) -> None:
    """A file root raises NotADirectoryError."""
    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")

    with pytest.raises(NotADirectoryError):
        daemon._search_files_entries(str(file_path), patterns=["*"])


def test_search_result_limit_raises(tmp_path: Path) -> None:
    """Exceeding max_results raises the internal limit error."""
    _tree(tmp_path)

    with pytest.raises(daemon._SearchLimitExceeded):
        daemon._search_files_entries(str(tmp_path), patterns=["*"], max_results=2)


@linux_only
def test_search_request_filters_reject_oversized_input() -> None:
    """Oversized pattern lists and patterns are rejected with bad_request."""
    _, _, _, too_many = daemon._search_request_filters(
        {"path": "/tmp", "patterns": ["x"] * 257},
    )
    assert too_many is not None

    _, _, _, too_long = daemon._search_request_filters(
        {"path": "/tmp", "patterns": ["x" * 4097]},
    )
    assert too_long is not None

    _, _, _, excludes = daemon._search_request_filters(
        {"path": "/tmp", "patterns": ["*"], "exclude_patterns": ["x"] * 257},
    )
    assert excludes is not None


def test_search_does_not_follow_symlinks(tmp_path: Path) -> None:
    """Symlinked files and directories never enter the result."""
    root = tmp_path / "root"
    root.mkdir()
    _tree(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.log").write_text("secret", encoding="utf-8")
    (root / "linked-dir").symlink_to(outside, target_is_directory=True)
    (root / "linked.log").symlink_to(outside / "secret.log")

    items = daemon._search_files_entries(str(root), patterns=["*.log"])
    assert "secret.log" not in _names(items)
    assert "linked.log" not in _names(items)


class _DummyState:
    """Minimal lifecycle hooks used by ``_handle_connection``."""

    @staticmethod
    def begin_request() -> None:
        """No-op request start hook."""

    @staticmethod
    def end_request() -> None:
        """No-op request end hook."""


class _NoFallbackManager:
    """Manager stand-in that fails if the exec fallback is attempted."""

    @staticmethod
    async def exec_in_sandbox(*_args: object, **_kwargs: object) -> None:
        """Fail the test when a search falls back to exec."""
        raise AssertionError("search must not fall back to exec")


class _FallbackManager:
    """Manager stand-in that records the exec fallback call."""

    def __init__(self) -> None:
        self.calls = 0

    async def exec_in_sandbox(
        self,
        *_args: object,
        **_kwargs: object,
    ) -> SimpleNamespace:
        """Return an empty list for the fallback search script."""
        self.calls += 1
        return SimpleNamespace(exit_code=0, stdout="[]", stderr="")


@linux_only
def test_process_search_files_ipc_roundtrip(tmp_path: Path) -> None:
    """The runtime client and daemon handler complete one IPC roundtrip."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _tree(tree)

    sock_dir = tempfile.mkdtemp(prefix="jbs-")
    sock_path = os.path.join(sock_dir, "c.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(sock_path)
    listener.listen(1)

    def serve() -> None:
        """Accept one client and run the real daemon connection handler."""
        conn, _ = listener.accept()
        daemon._handle_connection(conn, _DummyState())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        runtime = process_runtime.ProcessRuntime.__new__(process_runtime.ProcessRuntime)
        call = process_runtime._DaemonSearchFilesCall(
            socket_path=Path(sock_path),
            sandbox_path=str(tree),
            patterns=["*.log"],
            exclude_patterns=None,
        )
        response = process_runtime.ProcessRuntime._search_files_via_daemon_blocking(
            runtime, call,
        )
    finally:
        listener.close()
        thread.join(timeout=5)
        shutil.rmtree(sock_dir, ignore_errors=True)

    assert response["ok"] is True
    assert _names(response["items"]) == ["a.log", "b.log"]


@linux_only
def test_daemon_search_rejects_missing_path() -> None:
    """A search request without a path is rejected with bad_request."""
    client, server = socket.socketpair()
    thread = threading.Thread(
        target=lambda: daemon._handle_connection(server, _DummyState()),
        daemon=True,
    )
    thread.start()
    try:
        daemon._send_frame(
            client,
            daemon.json.dumps(
                {"v": daemon.PROTOCOL_VERSION, "type": "search_files", "path": ""},
            ).encode(),
        )
        response = daemon.json.loads(daemon._recv_frame(client, 1 << 20).decode())
    finally:
        client.close()
        thread.join(timeout=5)

    assert response["ok"] is False
    assert response["error"] == "bad_request"


@pytest.mark.asyncio
async def test_manager_maps_limit_exceeded() -> None:
    """The manager translates limit_exceeded into LimitExceededError."""

    class _FakeRuntime:
        """Runtime stub that always reports the result limit."""

        runtime_name = "process"

        @staticmethod
        async def search_files(*_args: object, **_kwargs: object) -> RuntimeFileOpResult:
            """Return a limit_exceeded file-op result."""
            return RuntimeFileOpResult(
                ok=False, error="limit_exceeded", detail="File search result limit",
            )

    with pytest.raises(LimitExceededError):
        await SandboxManager._search_files_in_sandbox_tracked(
            object(), "sandbox", "/root", "*.log", None, _FakeRuntime(),
        )


@pytest.mark.parametrize(
    "error", ["unsupported", "transport_failure", "daemon_unavailable"]
)
@pytest.mark.asyncio
async def test_manager_falls_back_on_ipc_failure(error: str) -> None:
    """IPC/unsupported failures fall back to exec like list/read/write."""

    class _FakeRuntime:
        """Runtime stub that returns an IPC failure."""

        runtime_name = "process"

        @staticmethod
        async def search_files(*_args: object, **_kwargs: object) -> RuntimeFileOpResult:
            """Return the configured IPC failure."""
            return RuntimeFileOpResult(ok=False, error=error, detail="ipc down")

    manager = _FallbackManager()
    result = await SandboxManager._search_files_in_sandbox_tracked(
        manager, "sandbox", "/root", "*.log", None, _FakeRuntime(),
    )
    assert result == []
    assert manager.calls == 1


@pytest.mark.asyncio
async def test_manager_does_not_fallback_on_search_timeout() -> None:
    """Search timeouts surface directly instead of re-scanning via exec."""

    class _FakeRuntime:
        """Runtime stub that returns search_timeout."""

        runtime_name = "process"

        @staticmethod
        async def search_files(*_args: object, **_kwargs: object) -> RuntimeFileOpResult:
            """Return a search_timeout file-op result."""
            return RuntimeFileOpResult(
                ok=False, error="search_timeout", detail="timed out",
            )

    with pytest.raises(RuntimeUnavailableError):
        await SandboxManager._search_files_in_sandbox_tracked(
            _NoFallbackManager(), "sandbox", "/root", "*.log", None, _FakeRuntime(),
        )


@pytest.mark.asyncio
async def test_manager_maps_bad_request_to_request_error() -> None:
    """Invalid search filters surface as RequestFormatError."""

    class _FakeRuntime:
        """Runtime stub that returns bad_request."""

        runtime_name = "process"

        @staticmethod
        async def search_files(*_args: object, **_kwargs: object) -> RuntimeFileOpResult:
            """Return a bad_request file-op result."""
            return RuntimeFileOpResult(
                ok=False, error="bad_request", detail="bad patterns",
            )

    with pytest.raises(RequestFormatError):
        await SandboxManager._search_files_in_sandbox_tracked(
            _NoFallbackManager(), "sandbox", "/root", "*.log", None, _FakeRuntime(),
        )


def test_search_timeout_response_stays_distinct() -> None:
    """Daemon timeout responses keep their own error code."""
    runtime = process_runtime.ProcessRuntime.__new__(process_runtime.ProcessRuntime)
    result = runtime._search_files_result_from_response(
        {"ok": False, "error": "search_timeout", "detail": "timed out"},
    )
    assert result.ok is False
    assert result.error == "search_timeout"


@linux_only
def test_daemon_search_timeout_is_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A daemon-side timeout returns search_timeout and stops walking."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _tree(tree)
    monkeypatch.setattr(daemon, "SEARCH_TIMEOUT_SECONDS", 0.0)

    client, server = socket.socketpair()
    thread = threading.Thread(
        target=lambda: daemon._handle_connection(server, _DummyState()),
        daemon=True,
    )
    thread.start()
    try:
        daemon._send_frame(
            client,
            daemon.json.dumps(
                {
                    "v": daemon.PROTOCOL_VERSION,
                    "type": "search_files",
                    "path": str(tree),
                    "patterns": ["*"],
                },
            ).encode(),
        )
        response = daemon.json.loads(daemon._recv_frame(client, 1 << 20).decode())
    finally:
        client.close()
        thread.join(timeout=5)

    assert response["ok"] is False
    assert response["error"] == "search_timeout"


@linux_only
def test_peer_closed_detects_disconnect() -> None:
    """A closed peer is detected by the non-blocking peek."""
    client, server = socket.socketpair()
    try:
        assert daemon._peer_closed(server) is False
        client.close()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and not daemon._peer_closed(server):
            time.sleep(0.01)
        assert daemon._peer_closed(server) is True
    finally:
        server.close()
