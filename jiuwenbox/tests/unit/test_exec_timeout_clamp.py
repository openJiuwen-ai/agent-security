# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for exec-timeout clamping.

``timeout_seconds`` comes straight off the request body and used to be
forwarded to the sandbox daemon untouched: a negative or zero value made
``subprocess.communicate`` raise ``TimeoutExpired`` immediately (the command
was reported as timed out without ever running), and an unbounded value
tripped Python's ``OverflowError: timeout is too large``.
"""

from __future__ import annotations

import math

import pytest

from jiuwenbox.api.limits import (
    DEFAULT_EXEC_TIMEOUT_SECONDS,
    DEFAULT_LIMITS,
    MAX_EXEC_TIMEOUT_SECONDS,
    clamp_exec_timeout,
    resolve_limits,
)


class TestClampExecTimeout:
    @staticmethod
    def test_none_falls_back_to_default():
        assert clamp_exec_timeout(None) == DEFAULT_EXEC_TIMEOUT_SECONDS

    @staticmethod
    @pytest.mark.parametrize("bad", [-1, -0.5, 0, 0.0])
    def test_non_positive_falls_back_to_default(bad):
        """A negative/zero timeout used to surface as an immediate timeout."""
        assert clamp_exec_timeout(bad) == DEFAULT_EXEC_TIMEOUT_SECONDS

    @staticmethod
    def test_huge_value_is_capped():
        assert clamp_exec_timeout(10**9) == DEFAULT_LIMITS.max_exec_timeout_seconds

    @staticmethod
    def test_normal_value_passes_through():
        assert math.isclose(clamp_exec_timeout(30), 30.0)

    @staticmethod
    def test_nan_falls_back_to_default():
        assert clamp_exec_timeout(float("nan")) == DEFAULT_EXEC_TIMEOUT_SECONDS

    @staticmethod
    def test_cap_follows_env_override():
        limits = resolve_limits(environ={"JIUWENBOX_EXEC_TIMEOUT_SECONDS": "60"})
        assert math.isclose(clamp_exec_timeout(600, limits), 60.0)

    @staticmethod
    def test_exactly_at_cap_is_preserved():
        cap = DEFAULT_LIMITS.max_exec_timeout_seconds
        assert clamp_exec_timeout(cap) == cap

    @staticmethod
    def test_default_never_exceeds_cap():
        """A cap configured below the default must still be honoured."""
        limits = resolve_limits(environ={"JIUWENBOX_EXEC_TIMEOUT_SECONDS": "5"})
        assert math.isclose(clamp_exec_timeout(None, limits), 5.0)

    @staticmethod
    def test_module_constant_is_the_documented_cap():
        assert math.isclose(MAX_EXEC_TIMEOUT_SECONDS, 3600.0)

    @staticmethod
    def test_env_override_applies_without_explicit_limits(monkeypatch):
        """The serving path passes no ``limits``; the env var must still win.

        ``DEFAULT_LIMITS`` is frozen at import with ``environ={}``, so
        defaulting to it made ``JIUWENBOX_EXEC_TIMEOUT_SECONDS`` a no-op on
        the real request path - a long-task operator would set the variable,
        see it ignored, and still be capped at the built-in 3600s.
        """
        monkeypatch.setenv("JIUWENBOX_EXEC_TIMEOUT_SECONDS", "60")
        assert math.isclose(clamp_exec_timeout(10**9), 60.0)
        assert math.isclose(clamp_exec_timeout(None), 60.0)

    @staticmethod
    def test_env_override_raises_the_ceiling(monkeypatch):
        """Raising the cap must let a genuinely long task through."""
        monkeypatch.setenv("JIUWENBOX_EXEC_TIMEOUT_SECONDS", "86400")
        assert math.isclose(clamp_exec_timeout(7200), 7200.0)
        assert math.isclose(clamp_exec_timeout(10**9), 86400.0)
