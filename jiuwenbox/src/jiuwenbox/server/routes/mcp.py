# Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
"""MCP route: expose JiuwenBox sandbox capabilities via remote MCP."""

from __future__ import annotations

import logging
import os
import time
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel

from jiuwenbox.logging_config import configure_logging
from jiuwenbox.models.sandbox import SandboxSpec
from jiuwenbox.server.sandbox_manager import SandboxExecRequest, SandboxListRequest
from jiuwenbox.supervisor.daemon_ipc import MAX_FILE_BYTES

configure_logging()
logger = logging.getLogger(__name__)

ENV_MCP_ALLOWED_HOSTS = "JIUWENBOX_MCP_ALLOWED_HOSTS"

_DEFAULT_ALLOWED_HOSTS = [
    "localhost",
    "localhost:8321",
    "127.0.0.1",
    "127.0.0.1:8321",
]


def _build_transport_security() -> TransportSecuritySettings:
    allowed = list(_DEFAULT_ALLOWED_HOSTS)
    extra = os.environ.get(ENV_MCP_ALLOWED_HOSTS, "").strip()
    if extra:
        for host in extra.split(","):
            h = host.strip()
            if h and h not in allowed:
                allowed.append(h)
    logger.info("MCP allowed hosts: %s", allowed)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed,
    )


mcp_server = FastMCP(
    "jiuwenbox-mcp",
    instructions=(
        "JiuwenBox sandbox execution server. Use sandbox_run_command to execute "
        "commands, sandbox_read_file / sandbox_write_file / sandbox_list_files "
        "for workspace files, and sandbox_delete to remove a sandbox."
    ),
    transport_security=_build_transport_security(),
)


class SandboxRunCommandParams(BaseModel):
    """Parameters for sandbox_run_command MCP tool.

    FastMCP automatically flattens BaseModel fields into individual MCP tool
    parameters in the JSON Schema, so MCP clients still pass each field as a
    separate argument (not a nested object).
    """

    command: list[str]
    timeout_seconds: int = 10
    workdir: str | None = None
    env: dict[str, str] | None = None
    stdin: str | None = None
    sandbox_id: str | None = None
    keep_sandbox: bool = False


@mcp_server.tool()
async def sandbox_run_command(
    params: SandboxRunCommandParams,
) -> dict[str, Any]:
    """Execute a command inside a JiuwenBox sandbox.

    If sandbox_id is provided, reuses that sandbox.
    Otherwise, creates a temporary sandbox and deletes it after execution
    (unless keep_sandbox is True).
    """
    command = params.command
    timeout_seconds = params.timeout_seconds
    workdir = params.workdir
    env = params.env
    stdin = params.stdin
    sandbox_id = params.sandbox_id
    keep_sandbox = params.keep_sandbox

    if not command:
        return {
            "sandbox_id": sandbox_id or "",
            "exit_code": -1,
            "stdout": "",
            "stderr": "command must not be empty",
            "duration_ms": 0,
            "created_sandbox": False,
            "deleted_sandbox": False,
        }

    if timeout_seconds < 1:
        timeout_seconds = 1
    elif timeout_seconds > 300:
        timeout_seconds = 300

    from jiuwenbox.server.app import get_manager

    mgr = get_manager()

    created_sandbox = False
    deleted_sandbox = False
    used_sandbox_id = sandbox_id

    if used_sandbox_id is None:
        ref = await mgr.create_sandbox(SandboxSpec(env=env or {}))
        used_sandbox_id = ref.id
        created_sandbox = True
        logger.info("MCP auto-created sandbox %s", used_sandbox_id)

    start_ms = time.monotonic()
    try:
        stdin_data = stdin.encode() if stdin else None
        result = await mgr.exec_in_sandbox(
            sandbox_id=used_sandbox_id,
            request=SandboxExecRequest(
                command=list(command),
                workdir=workdir,
                env=env,
                stdin_data=stdin_data,
                timeout=float(timeout_seconds),
            ),
        )
        duration_ms = round((time.monotonic() - start_ms) * 1000)
    except Exception as exc:
        duration_ms = round((time.monotonic() - start_ms) * 1000)
        logger.exception("MCP sandbox_run_command failed: %s", exc)
        if created_sandbox and not keep_sandbox:
            try:
                await mgr.delete_sandbox(used_sandbox_id)
                deleted_sandbox = True
            except Exception:
                logger.exception(
                    "MCP failed to delete sandbox %s after exec error",
                    used_sandbox_id,
                )
        return {
            "sandbox_id": used_sandbox_id,
            "exit_code": -1,
            "stdout": "",
            "stderr": str(exc),
            "duration_ms": duration_ms,
            "created_sandbox": created_sandbox,
            "deleted_sandbox": deleted_sandbox,
        }

    if created_sandbox and not keep_sandbox:
        try:
            await mgr.delete_sandbox(used_sandbox_id)
            deleted_sandbox = True
        except Exception:
            logger.exception(
                "MCP failed to delete sandbox %s after exec",
                used_sandbox_id,
            )

    return {
        "sandbox_id": used_sandbox_id,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "duration_ms": duration_ms,
        "created_sandbox": created_sandbox,
        "deleted_sandbox": deleted_sandbox,
    }


class SandboxReadFileParams(BaseModel):
    """Parameters for sandbox_read_file."""

    sandbox_id: str
    sandbox_path: str


class SandboxWriteFileParams(BaseModel):
    """Parameters for sandbox_write_file."""

    sandbox_id: str
    sandbox_path: str
    content: str


class SandboxListFilesParams(BaseModel):
    """Parameters for sandbox_list_files."""

    sandbox_id: str
    sandbox_path: str
    recursive: bool = False
    max_depth: int | None = None
    include_files: bool = True
    include_dirs: bool = True


class SandboxDeleteParams(BaseModel):
    """Parameters for sandbox_delete."""

    sandbox_id: str


@mcp_server.tool()
async def sandbox_read_file(params: SandboxReadFileParams) -> dict[str, Any]:
    """Read a UTF-8 text file from a JiuwenBox sandbox."""
    from jiuwenbox.server.app import get_manager

    try:
        mgr = get_manager()
        content = await mgr.download_file_from_sandbox(
            params.sandbox_id, params.sandbox_path,
        )
    except FileNotFoundError:
        return {
            "sandbox_id": params.sandbox_id,
            "sandbox_path": params.sandbox_path,
            "error": f"File not found: {params.sandbox_path}",
        }
    except Exception as exc:
        logger.exception("MCP sandbox_read_file failed: %s", exc)
        return {
            "sandbox_id": params.sandbox_id,
            "sandbox_path": params.sandbox_path,
            "error": str(exc),
        }
    return {
        "sandbox_id": params.sandbox_id,
        "sandbox_path": params.sandbox_path,
        "content": content.decode("utf-8", "replace"),
        "size": len(content),
    }


@mcp_server.tool()
async def sandbox_write_file(params: SandboxWriteFileParams) -> dict[str, Any]:
    """Write UTF-8 text content to a file inside a JiuwenBox sandbox."""
    from jiuwenbox.server.app import get_manager

    try:
        mgr = get_manager()
        payload = params.content.encode("utf-8")
        if len(payload) > MAX_FILE_BYTES:
            mgr.record_upload_rejected(
                params.sandbox_id,
                params.sandbox_path,
                reason="too_large",
                size=len(payload),
            )
            return {
                "sandbox_id": params.sandbox_id,
                "sandbox_path": params.sandbox_path,
                "ok": False,
                "error": "too_large",
                "limit_bytes": MAX_FILE_BYTES,
            }
        await mgr.upload_file_to_sandbox(
            params.sandbox_id, params.sandbox_path, payload,
        )
    except Exception as exc:
        logger.exception("MCP sandbox_write_file failed: %s", exc)
        return {
            "sandbox_id": params.sandbox_id,
            "sandbox_path": params.sandbox_path,
            "ok": False,
            "error": str(exc),
        }
    return {
        "sandbox_id": params.sandbox_id,
        "sandbox_path": params.sandbox_path,
        "ok": True,
        "bytes_written": len(payload),
    }


@mcp_server.tool()
async def sandbox_list_files(params: SandboxListFilesParams) -> dict[str, Any]:
    """List files and directories under a path in a JiuwenBox sandbox."""
    from jiuwenbox.server.app import get_manager

    try:
        mgr = get_manager()
        items = await mgr.list_files_in_sandbox(
            sandbox_id=params.sandbox_id,
            request=SandboxListRequest(
                sandbox_path=params.sandbox_path,
                recursive=params.recursive,
                max_depth=params.max_depth,
                include_files=params.include_files,
                include_dirs=params.include_dirs,
            ),
        )
    except FileNotFoundError:
        return {
            "sandbox_id": params.sandbox_id,
            "sandbox_path": params.sandbox_path,
            "error": f"Directory not found: {params.sandbox_path}",
        }
    except Exception as exc:
        logger.exception("MCP sandbox_list_files failed: %s", exc)
        return {
            "sandbox_id": params.sandbox_id,
            "sandbox_path": params.sandbox_path,
            "error": str(exc),
        }
    return {
        "sandbox_id": params.sandbox_id,
        "sandbox_path": params.sandbox_path,
        "items": items,
    }


@mcp_server.tool()
async def sandbox_delete(params: SandboxDeleteParams) -> dict[str, Any]:
    """Delete a JiuwenBox sandbox and release its runtime resources."""
    from jiuwenbox.server.app import get_manager

    try:
        mgr = get_manager()
        await mgr.delete_sandbox(params.sandbox_id)
    except Exception as exc:
        logger.exception("MCP sandbox_delete failed: %s", exc)
        return {
            "sandbox_id": params.sandbox_id,
            "deleted": False,
            "error": str(exc),
        }
    return {"sandbox_id": params.sandbox_id, "deleted": True}
