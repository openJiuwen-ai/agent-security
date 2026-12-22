# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Rejected upload audit records reject unsafe sandbox IDs."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from jiuwenbox.models.common import AuditEventType
from jiuwenbox.server.audit_guard import GuardedAuditLogger
from jiuwenbox.server.audit_logger import AuditLogger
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


def test_guarded_audit_logger_rejects_unsafe_id_before_path_construction(tmp_path):
    logs = tmp_path / "logs"
    audit = AuditLogger(log_dir=logs, filename_strategy="plain")
    guarded = GuardedAuditLogger(audit)

    with pytest.raises(InvalidSandboxIdError):
        guarded.log(AuditEventType.FILE_TRANSFER, "../escape", reason="too_large")
    with pytest.raises(InvalidSandboxIdError):
        guarded.read_logs_raw("../escape")
    with pytest.raises(InvalidSandboxIdError):
        guarded.delete_logs("../escape")

    assert not (tmp_path / "escape.log").exists()
    assert not (logs / "escape.log").exists()
    assert list(logs.glob("*.log")) == []


def test_guarded_audit_logger_delegates_valid_sandbox_id(tmp_path):
    logs = tmp_path / "logs"
    audit = AuditLogger(log_dir=logs, filename_strategy="plain")
    guarded = GuardedAuditLogger(audit)

    guarded.log(AuditEventType.FILE_TRANSFER, "sb-1", reason="too_large", ok=False)
    audit.flush()

    assert (logs / "sb-1.log").exists()
    assert "sb-1" in guarded.read_logs_raw("sb-1")


def test_sandbox_manager_wraps_audit_logger_with_validation(tmp_path):
    audit = AuditLogger(log_dir=tmp_path / "logs", filename_strategy="plain")
    manager = SandboxManager(runtime=SimpleNamespace(), audit_logger=audit, state_dir=tmp_path)

    with pytest.raises(InvalidSandboxIdError):
        manager.audit.log(AuditEventType.FILE_TRANSFER, "victim*")

    assert list((tmp_path / "logs").glob("*.log")) == []
