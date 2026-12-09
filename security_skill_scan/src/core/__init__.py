"""Core abstractions for security_skill_scan.

Re-exports the most important types so callers can import from a single
location:

    from security_skill_scan.core import (
        Finding, SkillContext, FlowConfig, FlowStageEntry,
        FlowLoader, StageRegistry,
    )
"""

from security_skill_scan.core.flow import FlowConfig, FlowLoader, FlowStageEntry
from security_skill_scan.core.stages import StageRegistry, StageType
from security_skill_scan.core.types import Finding, SkillContext

__all__ = [
    "Finding",
    "FlowConfig",
    "FlowLoader",
    "FlowStageEntry",
    "SkillContext",
    "StageRegistry",
    "StageType",
]
