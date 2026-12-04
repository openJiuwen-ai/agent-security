"""security_skill_scan — security scan for agent skill and package targets.

Two entry points, one DAG.  The caller decides what it is scanning by
choosing the entry point; nothing is detected from the target's content.

Scan a skill (declaration document ``SKILL.md``, text-side stages included)::

    from security_skill_scan import scan_skill
    from security_skill_scan.audit import SyncCallback

    events: list[AuditEvent] = []
    result = await scan_skill(
        "./my-skill",
        subscribers=[SyncCallback(events.append)],
    )

Scan a package (declaration document ``README.md``, text-side stages omitted)::

    from security_skill_scan import scan_package

    result = await scan_package("./my-package")
"""

from security_skill_scan.entrypoints import (
    AsyncQueueSubscriber,
    AuditEmitter,
    Finding,
    ScanResult,
    SkillContext,
    SSEBridge,
    SyncCallback,
    scan_package,
    scan_skill,
)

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
