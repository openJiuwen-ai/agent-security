# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""MCP file and lifecycle tools wrap the existing SandboxManager APIs."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from jiuwenbox.server.routes import mcp as mcp_routes


@pytest.mark.asyncio
async def test_mcp_registers_file_and_lifecycle_tools():
    tools = await mcp_routes.mcp_server.list_tools()
    names = {tool.name for tool in tools}
    assert {
        "sandbox_run_command",
        "sandbox_read_file",
        "sandbox_write_file",
        "sandbox_list_files",
        "sandbox_delete",
    } <= names


@pytest.mark.asyncio
async def test_mcp_read_write_list_delete_tools(monkeypatch):
    mgr = SimpleNamespace(
        download_file_from_sandbox=AsyncMock(return_value=b"hello world"),
        upload_file_to_sandbox=AsyncMock(return_value=None),
        list_files_in_sandbox=AsyncMock(return_value=[{"name": "a.txt"}]),
        delete_sandbox=AsyncMock(return_value=None),
    )
    monkeypatch.setattr("jiuwenbox.server.app.get_manager", lambda: mgr)

    read = await mcp_routes.sandbox_read_file(
        mcp_routes.SandboxReadFileParams(sandbox_id="sb-1", sandbox_path="/tmp/a.txt"),
    )
    assert read == {
        "sandbox_id": "sb-1",
        "sandbox_path": "/tmp/a.txt",
        "content": "hello world",
        "size": 11,
    }

    write = await mcp_routes.sandbox_write_file(
        mcp_routes.SandboxWriteFileParams(
            sandbox_id="sb-1", sandbox_path="/tmp/b.txt", content="payload",
        ),
    )
    assert write["ok"] is True and write["bytes_written"] == 7
    mgr.upload_file_to_sandbox.assert_awaited_once_with("sb-1", "/tmp/b.txt", b"payload")

    listed = await mcp_routes.sandbox_list_files(
        mcp_routes.SandboxListFilesParams(
            sandbox_id="sb-1", sandbox_path="/tmp", recursive=True,
        ),
    )
    assert listed["items"] == [{"name": "a.txt"}]
    request = mgr.list_files_in_sandbox.await_args.kwargs["request"]
    assert request.recursive is True

    deleted = await mcp_routes.sandbox_delete(
        mcp_routes.SandboxDeleteParams(sandbox_id="sb-1"),
    )
    assert deleted == {"sandbox_id": "sb-1", "deleted": True}
    mgr.delete_sandbox.assert_awaited_once_with("sb-1")


@pytest.mark.asyncio
async def test_mcp_file_tools_report_errors(monkeypatch):
    mgr = SimpleNamespace(
        download_file_from_sandbox=AsyncMock(side_effect=FileNotFoundError),
        upload_file_to_sandbox=AsyncMock(side_effect=RuntimeError("disk full")),
        list_files_in_sandbox=AsyncMock(side_effect=FileNotFoundError),
        delete_sandbox=AsyncMock(side_effect=RuntimeError("busy")),
    )
    monkeypatch.setattr("jiuwenbox.server.app.get_manager", lambda: mgr)

    read = await mcp_routes.sandbox_read_file(
        mcp_routes.SandboxReadFileParams(sandbox_id="sb-1", sandbox_path="/nope"),
    )
    assert "File not found" in read["error"]

    write = await mcp_routes.sandbox_write_file(
        mcp_routes.SandboxWriteFileParams(
            sandbox_id="sb-1", sandbox_path="/tmp/x", content="x",
        ),
    )
    assert write["ok"] is False and "disk full" in write["error"]

    listed = await mcp_routes.sandbox_list_files(
        mcp_routes.SandboxListFilesParams(sandbox_id="sb-1", sandbox_path="/nope"),
    )
    assert "Directory not found" in listed["error"]

    deleted = await mcp_routes.sandbox_delete(
        mcp_routes.SandboxDeleteParams(sandbox_id="sb-1"),
    )
    assert deleted["deleted"] is False and "busy" in deleted["error"]


@pytest.mark.asyncio
async def test_mcp_write_file_enforces_upload_size_limit(monkeypatch):
    mgr = SimpleNamespace(
        upload_file_to_sandbox=AsyncMock(return_value=None),
        record_upload_rejected=Mock(),
    )
    monkeypatch.setattr("jiuwenbox.server.app.get_manager", lambda: mgr)
    monkeypatch.setattr(mcp_routes, "MAX_FILE_BYTES", 4)

    too_large = await mcp_routes.sandbox_write_file(
        mcp_routes.SandboxWriteFileParams(
            sandbox_id="sb-1", sandbox_path="/tmp/big.txt", content="测试",
        ),
    )
    assert too_large["ok"] is False
    assert too_large["error"] == "too_large"
    assert too_large["limit_bytes"] == 4
    mgr.upload_file_to_sandbox.assert_not_awaited()
    mgr.record_upload_rejected.assert_called_once_with(
        "sb-1", "/tmp/big.txt", reason="too_large", size=6,
    )

    at_limit = await mcp_routes.sandbox_write_file(
        mcp_routes.SandboxWriteFileParams(
            sandbox_id="sb-1", sandbox_path="/tmp/ok.txt", content="abcd",
        ),
    )
    assert at_limit["ok"] is True and at_limit["bytes_written"] == 4
    mgr.upload_file_to_sandbox.assert_awaited_once_with(
        "sb-1", "/tmp/ok.txt", b"abcd",
    )


@pytest.mark.asyncio
async def test_mcp_file_tools_return_structured_errors_in_proxy_only_mode(monkeypatch):
    def no_manager():
        raise HTTPException(status_code=503, detail="Proxy service is not started")

    monkeypatch.setattr("jiuwenbox.server.app.get_manager", no_manager)

    read = await mcp_routes.sandbox_read_file(
        mcp_routes.SandboxReadFileParams(sandbox_id="sb-1", sandbox_path="/a"),
    )
    assert read["error"]
    write = await mcp_routes.sandbox_write_file(
        mcp_routes.SandboxWriteFileParams(
            sandbox_id="sb-1", sandbox_path="/a", content="x",
        ),
    )
    assert write["ok"] is False and write["error"]
    listed = await mcp_routes.sandbox_list_files(
        mcp_routes.SandboxListFilesParams(sandbox_id="sb-1", sandbox_path="/"),
    )
    assert listed["error"]
    deleted = await mcp_routes.sandbox_delete(
        mcp_routes.SandboxDeleteParams(sandbox_id="sb-1"),
    )
    assert deleted["deleted"] is False and deleted["error"]
