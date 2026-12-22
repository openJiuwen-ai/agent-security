# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Validated audit logger boundary for sandbox operations."""

from __future__ import annotations

from typing import Any

from jiuwenbox.models.common import AuditEvent, AuditEventType
from jiuwenbox.models.sandbox import validate_custom_sandbox_id


class GuardedAuditLogger:
    """Validate sandbox IDs before delegating audit operations.

    All ``SandboxManager`` audit writes and reads go through this single
    boundary so unsafe identifiers can never reach filesystem path or glob
    construction in ``AuditLogger``.
    """

    def __init__(self, audit: Any) -> None:
        self._audit = audit

    def log(self, event_type: AuditEventType, sandbox_id: str, **details: object) -> None:
        validate_custom_sandbox_id(sandbox_id)
        self._audit.log(event_type, sandbox_id, **details)

    def log_event(self, event: AuditEvent) -> None:
        validate_custom_sandbox_id(event.sandbox_id)
        self._audit.log_event(event)

    def log_event_sync(self, event: AuditEvent) -> None:
        validate_custom_sandbox_id(event.sandbox_id)
        self._audit.log_event_sync(event)

    def read_logs(self, sandbox_id: str) -> list[AuditEvent]:
        validate_custom_sandbox_id(sandbox_id)
        return self._audit.read_logs(sandbox_id)

    def read_logs_raw(self, sandbox_id: str) -> str:
        validate_custom_sandbox_id(sandbox_id)
        return self._audit.read_logs_raw(sandbox_id)

    def delete_logs(self, sandbox_id: str) -> None:
        validate_custom_sandbox_id(sandbox_id)
        self._audit.delete_logs(sandbox_id)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._audit, name)
