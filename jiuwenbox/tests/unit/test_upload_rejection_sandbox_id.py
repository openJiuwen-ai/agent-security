# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Rejected upload audit records reject unsafe sandbox IDs."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from jiuwenbox.server.audit_logger import AuditLogger
from jiuwenbox.server.routes import policy, sandbox
from jiuwenbox.server.runtime.errors import InvalidSandboxIdError
from jiuwenbox.server.sandbox_manager import SandboxManager


@pytest.mark.parametrize("sandbox_id", [
    "../escape",
    "..\\escape",
    "victim*",
    "sb-1?",
    "sb-[1]",
])
def test_rejected_upload_does_not_log_unsafe_sandbox_id(sandbox_id: str) -> None:
    manager = SimpleNamespace(audit=Mock())

    with pytest.raises(InvalidSandboxIdError):
        SandboxManager.record_upload_rejected(
            manager,
            sandbox_id,
            "/tmp/file",
            reason="too_large",
            size=1,
        )

    manager.audit.log.assert_not_called()


def test_rejected_upload_records_valid_sandbox_id() -> None:
    manager = SimpleNamespace(audit=Mock())

    SandboxManager.record_upload_rejected(
        manager,
        "sb-1",
        "/tmp/file",
        reason="too_large",
        size=1,
    )

    manager.audit.log.assert_called_once()
    args = manager.audit.log.call_args.args
    assert args[1] == "sb-1"


@pytest.mark.asyncio
@pytest.mark.parametrize("path_method,path", [
    ("post", "/api/v1/sandboxes/Bad_ID/upload"),
    ("get", "/api/v1/sandboxes/victim*/logs"),
    ("get", "/api/v1/policies/Bad_ID"),
])
async def test_http_routes_reject_invalid_sandbox_id_before_handler(
    monkeypatch,
    tmp_path,
    path_method,
    path,
):
    app = FastAPI()

    @app.exception_handler(InvalidSandboxIdError)
    async def invalid_sandbox_id_handler(request: Request, exc: InvalidSandboxIdError):
        del request
        return JSONResponse(status_code=400, content={"error": str(exc)})

    app.include_router(sandbox.router, prefix="/api/v1")
    app.include_router(policy.router, prefix="/api/v1")
    audit = AuditLogger(log_dir=tmp_path / "logs", filename_strategy="plain")
    manager = SimpleNamespace(audit=audit, get_logs=Mock(), get_policy=Mock())
    manager.record_upload_rejected = lambda *args, **kwargs: SandboxManager.record_upload_rejected(
        manager, *args, **kwargs,
    )
    monkeypatch.setattr(sandbox, "_mgr", lambda: manager)
    monkeypatch.setattr(policy, "_mgr", lambda: manager)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        request = getattr(client, path_method)
        kwargs = {"files": {"file": ("payload.bin", b"data")}} if path_method == "post" else {}
        response = await request(path, **kwargs)

    assert response.status_code == 400
    manager.get_logs.assert_not_called()
    manager.get_policy.assert_not_called()
    assert list((tmp_path / "logs").glob("*.log")) == []
    assert list(tmp_path.rglob("*.audit.log")) == []
