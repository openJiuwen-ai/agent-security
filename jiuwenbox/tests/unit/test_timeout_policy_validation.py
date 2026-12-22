# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Timeout policy validation rejects non-finite numeric values."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from jiuwenbox.models.policy import TimeoutPolicy
from jiuwenbox.server.routes import policy as policy_routes


@pytest.mark.parametrize(
    "value",
    ["nan", "NaN", "inf", "-inf", "1e309", float("nan"), float("inf"), float("-inf")],
)
@pytest.mark.parametrize("field", ["idle_timeout", "idle_check_interval"])
def test_timeout_policy_rejects_non_finite_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        TimeoutPolicy.model_validate({field: value})


def test_timeout_policy_keeps_valid_normalization() -> None:
    disabled = TimeoutPolicy.model_validate({"idle_timeout": 0, "idle_check_interval": "30"})
    assert disabled.idle_timeout is None
    assert disabled.idle_check_interval == 30.0


@pytest.mark.asyncio
async def test_update_timeout_rejects_non_finite_value(monkeypatch) -> None:
    timeout = TimeoutPolicy(idle_timeout=600, idle_check_interval=60)
    manager = SimpleNamespace(policy=SimpleNamespace(timeout=timeout))
    monkeypatch.setattr(policy_routes, "_mgr", lambda: manager)

    with pytest.raises(HTTPException) as exc_info:
        await policy_routes.update_timeout(
            policy_routes.UpdateTimeoutRequest(
                idle_timeout="nan",
                idle_check_interval="nan",
            )
        )

    assert exc_info.value.status_code == 400
