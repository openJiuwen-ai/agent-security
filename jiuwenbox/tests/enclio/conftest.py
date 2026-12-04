# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Fixtures and traceability for the first Linux functional validation."""

import json
import os
import sys
import hashlib
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from jiuwenbox.enclio import Deployment, LiteSandboxEngine, Mount, SandboxPolicy


def pytest_configure(config):
    config.addinivalue_line("markers", "cases(*ids): approved functional design identifiers")


def pytest_collection_modifyitems(items):
    path = Path(__file__).with_name("case_map.json")
    mappings = json.loads(path.read_text())
    for item in items:
        name = getattr(item, "originalname", item.name)
        if name in mappings:
            item.add_marker(pytest.mark.cases(*mappings[name]))


@pytest.fixture
def vm_deployment():
    if sys.platform != "linux" or os.environ.get("JIUWENBOX_LITE_E2E") != "1":
        pytest.skip("BLOCKED: requires the Linux VM functional deployment")
    runtime = [Mount("/usr", "/usr", mode="ro")]
    if Path("/etc/ssl/certs").is_dir():
        runtime.append(Mount("/etc/ssl/certs", "/etc/ssl/certs", mode="ro"))
    return Deployment(runtime_mounts=tuple(runtime), python=sys.executable, cleanup_seconds=2)


@pytest.fixture
def vm_engine(vm_deployment):
    return LiteSandboxEngine(vm_deployment)


@pytest.fixture
def vm_policy(tmp_path):
    return SandboxPolicy(mounts=(Mount(str(tmp_path), "/work"),), default_cwd="/work")


@pytest.fixture
def resource_policy(vm_policy):
    from jiuwenbox.models.policy import CgroupPolicy

    if os.environ.get("JIUWENBOX_LITE_RESOURCE_TESTS") != "1":
        pytest.skip("BLOCKED: requires an isolated writable cgroup management view")
    return replace(vm_policy, limits=CgroupPolicy(memory_max="128MiB", pids_max=64))


@pytest.fixture
def external_observer(vm_deployment, tmp_path, request):
    if os.geteuid() != 0:
        pytest.skip(
            "BLOCKED: independent /proc inspection of non-dumpable "
            "namespaces requires the scoped root observer phase"
        )
    from quality_observation import Observation

    observations = []

    def create(root=None):
        base = Path(os.environ.get("JIUWENBOX_QUALITY_EVIDENCE", str(tmp_path)))
        key = hashlib.sha256(request.node.nodeid.encode()).hexdigest()[:16]
        observer = Observation(os.getpid() if root is None else root, base / f"{key}-{len(observations)}.json")
        observations.append(observer)
        return observer

    yield create
    for observer in observations:
        observer.emergency_kill()
        observer.close()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    identifiers = sorted({value for mark in item.iter_markers("cases") for value in mark.args})
    if identifiers:
        report.user_properties.append(("design_cases", ",".join(identifiers)))


def pytest_terminal_summary(terminalreporter):
    destination = os.environ.get("JIUWENBOX_VALIDATION_REPORT")
    if not destination:
        return
    records = []
    for outcome in ("passed", "failed", "error", "skipped"):
        for report in terminalreporter.stats.get(outcome, []):
            records.append({
                "nodeid": report.nodeid, "phase": report.when, "outcome": outcome,
                "duration": report.duration, "properties": dict(report.user_properties),
                "detail": str(report.longrepr) if report.longrepr else "",
            })
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({
        "counts": dict(Counter(row["outcome"] for row in records)), "tests": records,
        "coverage_note": "Case mappings identify exercised evidence; they do not imply all design variants passed.",
    }, ensure_ascii=False, indent=2))
