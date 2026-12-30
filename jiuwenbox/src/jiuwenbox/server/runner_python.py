# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Select a Windows runner interpreter before policy paths and ACLs are prepared."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from jiuwenbox.server.environment import inherited_environment

logger = logging.getLogger(__name__)
RUNNER_PYTHON = "JIUWENBOX_RUNNER_PYTHON"
_PROBE = "from jiuwenbox.supervisor import win_exec, win_job, win_softdelete, win_acl, win_setup"


def runner_read_roots() -> list[str]:
    """Read roots needed by the selected interpreter and this package."""
    raw = (os.environ.get(RUNNER_PYTHON) or "").strip()
    if not raw:
        return []
    interpreter = Path(raw)
    if not interpreter.is_absolute() or interpreter.parent == Path(interpreter.anchor):
        return []
    roots = [str(interpreter.parent)]
    if not getattr(sys, "frozen", False):
        roots.append(str(Path(__file__).resolve().parents[1]))
    return roots


def runner_search_dirs() -> list[Path]:
    """Return the runner's Lib, Lib/site-packages and applicable JiuwenBox import root."""
    roots = runner_read_roots()
    if not roots:
        return []
    lib = Path(roots[0]) / "Lib"
    paths = [lib, lib / "site-packages"]
    if len(roots) > 1:
        source = Path(roots[1]).parent
        if source.name.lower() in {"site-packages", "src"}:
            paths.append(source)
    return list(dict.fromkeys(paths))


def _is_standard_python(candidate: Path) -> bool:
    return (candidate.is_file() and candidate.parent.name.lower() != "scripts"
            and candidate.parent != Path(candidate.anchor) and any(candidate.parent.glob("python3*.dll")))


def _candidates():
    yield Path(sys.executable)
    for variable, pattern in (
        ("ProgramFiles", "Python3*/python.exe"),
        ("LOCALAPPDATA", "Programs/Python/Python3*/python.exe"),
    ):
        directory = os.environ.get(variable)
        if directory:
            yield from sorted(Path(directory).glob(pattern))
    yield from sorted(Path(os.environ.get("SystemDrive", "C:") + "\\").glob("Python3*/python.exe"))
    yield Path(sys.base_prefix) / "python.exe"
    for directory in os.get_exec_path():
        entry = Path(directory.strip('"'))
        if entry.is_absolute():
            yield entry / "python.exe"
            yield entry / "python3.exe"


def standalone_runner_settings() -> dict[str, str]:
    if sys.platform != "win32" or getattr(sys, "frozen", False):
        return {}
    package_src = str(Path(__file__).resolve().parents[2])
    python_path = os.pathsep.join(dict.fromkeys(
        [package_src, *(part for part in os.environ.get("PYTHONPATH", "").split(os.pathsep) if part)]
    ))
    probe_env = inherited_environment(for_runner=True)
    # The probe runs as the host user. The real runner gets its own profile
    # fields from WindowsRuntime before importing these modules.
    for key in ("USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
        if key in os.environ:
            probe_env[key] = os.environ[key]
    probe_env["PYTHONPATH"] = python_path
    explicit = (os.environ.get(RUNNER_PYTHON) or "").strip()
    candidates = [Path(explicit)] if explicit else _candidates()
    deadline = time.monotonic() + 30
    seen = set()
    failures = []
    for candidate in candidates:
        try:
            if not candidate.is_absolute():
                continue
            candidate = candidate.resolve()
            key = os.path.normcase(candidate)
            if key in seen or not _is_standard_python(candidate):
                continue
            seen.add(key)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            result = subprocess.run(
                [str(candidate), "-P", "-c", _PROBE], env=probe_env, stdin=subprocess.DEVNULL,
                capture_output=True, encoding="utf-8", errors="replace", timeout=min(15, remaining),
                creationflags=subprocess.CREATE_NO_WINDOW, check=False,
            )
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            failures.append(f"{candidate}: {exc}")
            continue
        if result.returncode == 0:
            logger.info("Selected Windows runner Python: %s", candidate)
            return {RUNNER_PYTHON: str(candidate), "PYTHONPATH": python_path}
        stderr = result.stderr.strip().splitlines()
        failures.append(f"{candidate}: {stderr[-1][:500] if stderr else result.returncode}")
    logger.error("Windows runner Python probe failed: %s", failures)
    configured = f" {RUNNER_PYTHON}={explicit!r}" if explicit else ""
    raise RuntimeError(f"No standard Windows CPython can import the JiuwenBox runner.{configured}")


@contextmanager
def runner_environment(settings: dict[str, str]):
    previous = {key: os.environ.get(key) for key in settings}
    try:
        os.environ.update(settings)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
