# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Dockerfile exposes reproducible build arguments and installs from uv.lock."""

from __future__ import annotations

from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[2] / "docker" / "Dockerfile"


def test_dockerfile_supports_base_image_and_mirror_overrides():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "ARG BASE_IMAGE=openeuler/openeuler:24.03\nFROM ${BASE_IMAGE} AS base" in text
    assert "ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple" in text
    assert "ARG YUM_BASEURL=" in text
    assert "/etc/yum.repos.d/openEuler.repo" in text
    assert "--index-url \"${PIP_INDEX_URL}\"" in text
    # No pip command should hardcode the index URL after the ARG declaration.
    run_lines = "\n".join(line for line in text.splitlines() if "pip install" in line)
    assert "https://pypi.tuna.tsinghua.edu.cn/simple" not in run_lines


def test_dockerfile_installs_locked_dependencies():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY pyproject.toml uv.lock README.md ./" in text
    assert "uv export --frozen --no-dev --no-emit-project --extra docker" in text
    assert "--require-hashes" in text
    assert "-r /tmp/requirements.lock" in text
    assert "requirements.txt" not in text


def test_dockerfile_build_tools_stay_out_of_final_image():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "FROM base AS builder" in text
    assert "FROM base AS final" in text
    assert "COPY --from=builder /app/dist /tmp/dist" in text
    assert "/tmp/dist/jiuwenbox-*.whl" in text
    assert "jiuwenbox.whl" not in text
    builder, final = text.split("FROM base AS final", 1)
    assert "build==1.6.1 setuptools==84.2.1 wheel==0.48.0 uv==0.14.0" in builder
    assert "build==" not in final


def test_docker_extra_keeps_runtime_dependencies_in_lock():
    pyproject = DOCKERFILE.parents[1] / "pyproject.toml"
    lockfile = DOCKERFILE.parents[1] / "uv.lock"
    pyproject_text = pyproject.read_text(encoding="utf-8")
    lock_text = lockfile.read_text(encoding="utf-8")
    assert 'docker = [' in pyproject_text
    for requirement in ('"greenlet>=3.3.0"', '"jinja2>=3.0.0"', '"numexpr"'):
        assert requirement in pyproject_text
    for package in ("greenlet", "jinja2", "numexpr"):
        assert f'name = "{package}"' in lock_text
    root_lock = DOCKERFILE.parents[2] / "uv.lock"
    root_lock_text = root_lock.read_text(encoding="utf-8")
    member = root_lock_text.split('name = "jiuwenbox"', 1)[1].split("[[package]]", 1)[0]
    assert "docker = [" in member
    for package in ("greenlet", "jinja2", "numexpr"):
        assert f'{{ name = "{package}" }}' in member
