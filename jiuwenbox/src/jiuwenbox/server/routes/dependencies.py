# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Shared FastAPI dependencies for sandbox API routes."""

from __future__ import annotations

from fastapi import Request

from jiuwenbox.models.sandbox import validate_custom_sandbox_id


def validate_sandbox_id_path(request: Request) -> None:
    """Validate the ``{sandbox_id}`` path parameter before route handlers run."""
    sandbox_id = request.path_params.get("sandbox_id")
    if sandbox_id is not None:
        validate_custom_sandbox_id(sandbox_id)
