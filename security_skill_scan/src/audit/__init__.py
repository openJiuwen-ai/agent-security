"""Audit subsystem — event types, emitter, and subscribers.

Public API
----------
- ``AuditEvent``
- ``AuditEventType``
- ``AuditSubscriber`` (runtime-checkable Protocol)
- ``SyncCallback``
- ``AsyncQueueSubscriber``
- ``SSEBridge``
- ``AuditEmitter``
- ``set_scan_context`` / ``reset_scan_context``
"""

from security_skill_scan.audit.emitter import (
    AuditEmitter,
    reset_scan_context,
    set_scan_context,
)
from security_skill_scan.audit.events import AuditEvent, AuditEventType
from security_skill_scan.audit.subscribers import (
    AsyncQueueSubscriber,
    AuditSubscriber,
    SSEBridge,
    SyncCallback,
)

__all__ = [
    "AuditEvent",
    "AuditEventType",
    "AuditSubscriber",
    "SyncCallback",
    "AsyncQueueSubscriber",
    "SSEBridge",
    "AuditEmitter",
    "set_scan_context",
    "reset_scan_context",
]
