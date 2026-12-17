# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Build helpers for the C++17 native CPython extension ``security_accel._native``."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

NATIVE_BUILD_ENV = "SECURITY_ACCEL_BUILD_NATIVE"
NATIVE_BINARY_PATTERNS = ["*.pyd", "*.so", "*.dylib"]


def native_build_enabled() -> bool:
    """Return True when building a platform-specific native wheel is requested."""
    val = os.environ.get(NATIVE_BUILD_ENV, "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def compile_with_cxx(src_cpp: Path, out_bin: Path, *, portable: bool = False) -> Path:
    """Compile ``security_accel.cpp`` into a CPython extension using ``g++``/``clang++``."""
    compiler = shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        raise RuntimeError("No C++17 compiler (g++/clang++) found in PATH")

    out_bin.parent.mkdir(parents=True, exist_ok=True)
    inc_dir = sysconfig.get_path("include")
    cmd = [
        compiler,
        "-O3",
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
    if not portable:
        cmd.insert(2, "-march=native")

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
        cmd.insert(3, "-fPIC")
        if sys.platform == "darwin":
            cmd.extend(["-undefined", "dynamic_lookup"])

    logger.info("Building native kernel: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)
    logger.info("Built %s (%s bytes)", out_bin, f"{out_bin.stat().st_size:,}")
    return out_bin


def build() -> Path:
    """Compile ``security_accel._native`` in-place for local editable development."""
    pkg_root = Path(__file__).resolve().parent
    src_cpp = pkg_root / "csrc" / "security_accel.cpp"
    out_dir = pkg_root / "src" / "security_accel"
    default_suffix = ".pyd" if sys.platform == "win32" else ".so"
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or default_suffix
    out_bin = out_dir / f"_native{ext_suffix}"
    return compile_with_cxx(src_cpp, out_bin, portable=False)


def make_setuptools_ext_config(source_relpath: str) -> tuple[list[Any], dict[str, Any]]:
    """Return ``(ext_modules, cmdclass)`` for setuptools builds.

    By default returns empty ``ext_modules`` so universal ``py3-none-any`` wheels
    contain pure Python only. When ``SECURITY_ACCEL_BUILD_NATIVE=1`` is set,
    registers a real ``setuptools.Extension`` so the build backend emits proper
    interpreter, ABI, and platform wheel tags with ``Root-Is-Purelib: false``.
    """
    if not native_build_enabled():
        return [], {}

    from setuptools import Extension
    from setuptools.command.build_ext import build_ext

    class _SecurityAccelBuildExt(build_ext):
        def build_extensions(self) -> None:
            compiler_type = getattr(self.compiler, "compiler_type", "")
            for ext in self.extensions:
                if compiler_type == "msvc":
                    ext.extra_compile_args = ["/O2", "/std:c++17"]
                else:
                    ext.extra_compile_args = [
                        "-O3",
                        "-std=c++17",
                        "-Wall",
                        "-Wextra",
                        "-Wno-missing-field-initializers",
                        "-Wno-cast-function-type",
                    ]
            try:
                super().build_extensions()
            except Exception:
                if sys.platform != "win32" or not (shutil.which("g++") or shutil.which("clang++")):
                    raise
                for ext in self.extensions:
                    target = Path(self.get_ext_fullpath(ext.name))
                    compile_with_cxx(Path(ext.sources[0]), target, portable=True)

    ext = Extension(
        "security_accel._native",
        sources=[source_relpath],
        language="c++",
    )
    return [ext], {"build_ext": _SecurityAccelBuildExt}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    build()
