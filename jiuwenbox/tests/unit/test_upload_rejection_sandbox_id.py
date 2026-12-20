# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Rejected upload audit records reject unsafe sandbox IDs."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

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
