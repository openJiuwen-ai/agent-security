# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Setuptools build hook for optional C++17 native extension packaging."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from setuptools import setup


def _load_build_native() -> Any:
    helper_path = Path(__file__).resolve().parent / "build_native.py"
    spec = importlib.util.spec_from_file_location("security_accel_build_native", helper_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load build helper from {helper_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_helper = _load_build_native()
_ext_modules, _cmdclass = _helper.make_setuptools_ext_config("csrc/security_accel.cpp")

setup(
    ext_modules=_ext_modules,
    cmdclass=_cmdclass,
)
