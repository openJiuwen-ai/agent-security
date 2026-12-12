# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Build script for the C++17 native CPython extension ``security_accel._native``."""

from __future__ import annotations

import logging
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

logger = logging.getLogger(__name__)


def build() -> Path:
    pkg_root = Path(__file__).resolve().parent
    src_cpp = pkg_root / "csrc" / "security_accel.cpp"
    out_dir = pkg_root / "src" / "security_accel"
    out_dir.mkdir(parents=True, exist_ok=True)

    ext_suffix = (
        ".pyd" if sys.platform == "win32" else (sysconfig.get_config_var("EXT_SUFFIX") or ".so")
    )
    out_bin = out_dir / f"_native{ext_suffix}"

    compiler = shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        raise RuntimeError("No C++17 compiler (g++/clang++) found in PATH")

    inc_dir = sysconfig.get_path("include")
    cmd = [
        compiler,
        "-O3",
        "-march=native",
        "-std=c++17",
        "-shared",
        "-Wall",
        "-Wextra",
        "-Wno-missing-field-initializers",
        "-Wno-cast-function-type",
        f"-I{inc_dir}",
        str(src_cpp),
        "-o",
        str(out_bin),
    ]

    if sys.platform == "win32":
        py_base = Path(sysconfig.get_config_var("installed_base") or sys.base_prefix)
        ver = f"{sys.version_info.major}{sys.version_info.minor}"
        cmd.extend([
            f"-L{py_base}",
            f"-L{py_base / 'libs'}",
            f"-lpython{ver}",
            "-static-libgcc",
            "-static-libstdc++",
        ])
    else:
        cmd.insert(4, "-fPIC")
        if sys.platform == "darwin":
            cmd.extend(["-undefined", "dynamic_lookup"])

    logger.info("Building native kernel: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)
    logger.info("Built %s (%s bytes)", out_bin, f"{out_bin.stat().st_size:,}")
    return out_bin


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    build()
