"""Audit event types — re-exported from core/types.py.

This module exists to decouple the audit subsystem from the core package.
External consumers should import from ``audit.events`` or ``audit`` directly.
"""

from security_skill_scan.core.types import AuditEvent, AuditEventType

__all__ = [
    "AuditEvent",
    "AuditEventType",
]
