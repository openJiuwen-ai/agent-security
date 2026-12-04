"""Core-level public entry points.

Re-exports the two scan entry points defined by
:mod:`security_skill_scan.core.orchestrator` so they can be imported from a
single, well-known location::

    from security_skill_scan.core.entrypoints import scan_skill, scan_package

The kind of the scanned target is decided by the caller: it picks
:func:`scan_skill` for a skill (declaration document ``SKILL.md``, text-side
stages included) or :func:`scan_package` for a package (declaration document
``README.md``, text-side stages omitted).
"""

from security_skill_scan.core.orchestrator import scan_package, scan_skill

__all__ = [
    "scan_package",
    "scan_skill",
]
