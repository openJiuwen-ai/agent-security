# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Runtime capability probe route (``GET /api/v1/capabilities``)."""

from __future__ import annotations

import logging
from dataclasses import asdict
from typing import Any

from fastapi import APIRouter

from jiuwenbox.logging_config import configure_logging
from jiuwenbox.server.runtime.base import capabilities_for_runtime
from jiuwenbox.server.runtime.registry import (
    get_runtime,
    platform_default_runtime,
    runtime_names,
    verify_runtime_available,
)

router = APIRouter(tags=["capabilities"])

configure_logging()
logger = logging.getLogger(__name__)


def _describe_runtime(name: str) -> dict[str, Any]:
    """Return one runtime's availability and declared capability set."""
    entry: dict[str, Any] = {"name": name, "available": False, "capabilities": None}
    if not verify_runtime_available(name):
        return entry
    try:
        capabilities = capabilities_for_runtime(get_runtime(name))
    except Exception as exc:  # noqa: BLE001
        logger.warning("capability probe failed for runtime %r: %s", name, exc)
        entry["error"] = str(exc)
        return entry
    entry["available"] = True
    entry["capabilities"] = asdict(capabilities)
    return entry


@router.get("/capabilities")
async def get_capabilities():
    """Report each runtime's availability and capability flags on this host.

    Callers probe this endpoint before creating sandboxes instead of
    assuming every runtime supports every capability. A runtime that does
    not declare a capability reports it as ``false`` (fail-closed baseline).
    """
    return {
        "default_runtime": platform_default_runtime(),
        "runtimes": [_describe_runtime(name) for name in runtime_names()],
    }
