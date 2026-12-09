"""Public entry points for security_skill_scan.

This module re-exports the main public API surface so consumers can import
from a single, well-known location:

    from security_skill_scan.entrypoints import scan_skill, scan_package

Or, equivalently, from the package ``__init__``:

    from security_skill_scan import scan_skill, scan_package

The caller decides what it is scanning by choosing the entry point — nothing
is detected from the target's content:

    result = await scan_skill("./my-skill")      # SKILL.md, text side included
    result = await scan_package("./my-package")  # README.md, text side omitted
"""

from security_skill_scan.audit.emitter import AuditEmitter
from security_skill_scan.audit.subscribers import (
    AsyncQueueSubscriber,
    SSEBridge,
    SyncCallback,
)
from security_skill_scan.core.entrypoints import scan_package, scan_skill
from security_skill_scan.core.types import Finding, ScanResult, SkillContext

__all__ = [
    "AsyncQueueSubscriber",
    "AuditEmitter",
    "Finding",
    "SSEBridge",
    "ScanResult",
    "SkillContext",
    "SyncCallback",
    "scan_package",
    "scan_skill",
]
