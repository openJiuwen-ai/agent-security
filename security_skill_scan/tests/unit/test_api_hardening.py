"""Unit tests for API limits: registry TTL, upload budgets, background runs."""

from __future__ import annotations

import asyncio
import io
import threading
import time
import zipfile
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient
from security_skill_scan.api import routes, uploads
from security_skill_scan.api.app import _ttl_sweeper, create_app
from security_skill_scan.api.registry import ScanEntry, ScanRegistry
from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.errors import FlowValidationError
from security_skill_scan.core.types import AuditEvent, ScanResult


def _result(_scan_id: str = "") -> ScanResult:
    return ScanResult(
        skill_dir="/tmp/x",
        dir_hash="",
        risks=[],
        overall_risk_level="none",
        overall_confidence=0.0,
        audit_log=[],
        stage_durations={},
        flow_used="default_flow",
        target_kind="skill",
    )


class TestRegistryTtl:
    async def test_disabled_by_default(self) -> None:
        registry = ScanRegistry()
        entry = ScanEntry(scan_id="a")
        await registry.register(entry)
        await registry.set_result("a", _result("a"))
        assert await registry.get("a") is entry

    async def test_finished_entry_expires(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        await registry.register(ScanEntry(scan_id="a"))
        await registry.set_result("a", _result("a"))
        await asyncio.sleep(0.05)
        assert await registry.get("a") is None

    async def test_running_entry_is_kept(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        entry = ScanEntry(scan_id="a")
        await registry.register(entry)
        await asyncio.sleep(0.05)
        assert await registry.get("a") is entry

    async def test_purge_expired_returns_count(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        await registry.register(ScanEntry(scan_id="a"))
        await registry.set_result("a", _result("a"))
        await asyncio.sleep(0.05)
        assert await registry.purge_expired() == 1
        assert await registry.purge_expired() == 0

    @staticmethod
    def test_non_positive_ttl_is_rejected() -> None:
        with pytest.raises(ValueError):
            ScanRegistry(ttl_seconds=0)

    async def test_failed_scan_expires(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        await registry.register(ScanEntry(scan_id="a"))
        await registry.set_result("a", replace(_result("a"), status="failed"))
        await asyncio.sleep(0.05)
        assert await registry.get("a") is None

    async def test_unfinished_task_keeps_entry(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        blocker = asyncio.get_running_loop().create_future()
        entry = ScanEntry(scan_id="a", task=asyncio.ensure_future(blocker))
        await registry.register(entry)
        await registry.set_result("a", _result("a"))
        await asyncio.sleep(0.05)
        assert await registry.get("a") is entry
        blocker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await entry.task


class TestAppWiring:
    @staticmethod
    def test_ttl_is_wired_into_the_registry() -> None:
        app = create_app(scan_registry_ttl_seconds=30)
        assert app.state.scan_registry.ttl_seconds == 30

    @staticmethod
    def test_non_positive_ttl_rejects_app_creation() -> None:
        with pytest.raises(ValueError):
            create_app(scan_registry_ttl_seconds=0)

    @staticmethod
    def test_stage_budget_is_wired() -> None:
        from security_skill_scan.core.orchestrator import (
            DEFAULT_STAGE_TIMEOUT_SECONDS,
        )

        assert (
            create_app().state.stage_timeout_seconds
            == DEFAULT_STAGE_TIMEOUT_SECONDS
        )
        assert create_app(stage_timeout_seconds=None).state.stage_timeout_seconds is None
        assert create_app(stage_timeout_seconds=5).state.stage_timeout_seconds == 5

    @staticmethod
    def test_non_positive_stage_budget_rejects_app_creation() -> None:
        with pytest.raises(ValueError):
            create_app(stage_timeout_seconds=0)

    @staticmethod
    def test_one_flow_directory_wires_both_endpoints(tmp_path: Path) -> None:
        from security_skill_scan.core.orchestrator import (
            DEFAULT_FLOW_PATH,
            PACKAGE_FLOW_PATH,
        )

        for source in (DEFAULT_FLOW_PATH, PACKAGE_FLOW_PATH):
            (tmp_path / source.name).write_text(source.read_text())

        app = create_app(default_flow_path=tmp_path)

        assert app.state.endpoints["skill"].default_flow == tmp_path / "default_flow.yaml"
        assert (
            app.state.endpoints["package"].default_flow
            == tmp_path / "package_flow.yaml"
        )
        assert app.state.endpoints["skill"].flow_used == "default_flow"

    @staticmethod
    def test_a_flow_yaml_path_selects_its_directory(tmp_path: Path) -> None:
        from security_skill_scan.core.orchestrator import (
            DEFAULT_FLOW_PATH,
            PACKAGE_FLOW_PATH,
        )

        for source in (DEFAULT_FLOW_PATH, PACKAGE_FLOW_PATH):
            (tmp_path / source.name).write_text(source.read_text())

        app = create_app(default_flow_path=tmp_path / "package_flow.yaml")

        assert app.state.endpoints["skill"].default_flow.parent == tmp_path

    @staticmethod
    def test_a_missing_flow_path_is_rejected(tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="flow path not found"):
            create_app(default_flow_path=tmp_path / "does-not-exist")

    @staticmethod
    def test_a_sub_20k_prompt_budget_fails_at_startup(tmp_path: Path) -> None:
        from security_skill_scan.core.orchestrator import (
            DEFAULT_FLOW_PATH,
            PACKAGE_FLOW_PATH,
        )

        for source in (DEFAULT_FLOW_PATH, PACKAGE_FLOW_PATH):
            (tmp_path / source.name).write_text(source.read_text())
        flow = tmp_path / "default_flow.yaml"
        flow.write_text(
            flow.read_text().replace(
                "params: { backend: auto }",
                "params: { backend: auto, max_chars_per_batch: 19999 }",
            )
        )

        with pytest.raises(FlowValidationError, match="minimum is 20000"):
            create_app(default_flow_path=tmp_path)

    @staticmethod
    def test_the_registry_keeps_results_for_one_hour_by_default() -> None:
        app = create_app(stage_registry={})
        assert app.state.scan_registry.ttl_seconds == 3600.0

    async def test_the_configured_flow_reaches_the_scanner(
        self, tmp_path: Path
    ) -> None:
        """A custom flow directory must actually be used by the scan."""
        _write_flow_dir(tmp_path)
        captured: dict[str, str] = {}

        async def fake_scan(skill_dir: str, **kwargs: object) -> ScanResult:
            captured["flow_path"] = str(kwargs["flow_path"])
            return ScanResult(
                skill_dir=skill_dir,
                dir_hash="",
                risks=[],
                overall_risk_level="none",
                overall_confidence=0.0,
                audit_log=[],
                stage_durations={},
                flow_used="",
            )

        app = create_app(default_flow_path=tmp_path, stage_registry={})
        app.state.endpoints = {
            kind: replace(spec, scan=fake_scan)
            for kind, spec in app.state.endpoints.items()
        }
        with TestClient(app) as client:
            resp = client.post(
                "/scans",
                files={"file": ("skill.zip", _zip_bytes(), "application/zip")},
            )
            assert resp.status_code == 202, resp.text
            scan_id = resp.json()["scan_id"]
            for _ in range(100):
                body = client.get(f"/scans/{scan_id}").json()
                if body.get("status") != "running":
                    break
                time.sleep(0.02)
        assert captured["flow_path"] == str((tmp_path / "default_flow.yaml").resolve())

    @staticmethod
    def test_a_directory_without_the_package_flow_is_rejected(
        tmp_path: Path
    ) -> None:
        from security_skill_scan.core.orchestrator import DEFAULT_FLOW_PATH

        (tmp_path / "default_flow.yaml").write_text(DEFAULT_FLOW_PATH.read_text())

        with pytest.raises(ValueError, match="package_flow.yaml"):
            create_app(default_flow_path=tmp_path)


class TestTtlSweeper:
    async def test_sweeper_drops_expired_entries(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        await registry.register(ScanEntry(scan_id="a"))
        await registry.set_result("a", _result("a"))
        sweeper = asyncio.create_task(_ttl_sweeper(registry, 0.01))
        try:
            await asyncio.sleep(1.2)
            # Inspect the mapping directly: ``get()`` purges lazily and would
            # mask a sweeper that never runs.
            assert "a" not in getattr(registry, "_scans")
        finally:
            sweeper.cancel()
            with pytest.raises(asyncio.CancelledError):
                await sweeper

    async def test_sweeper_survives_a_failing_purge(self) -> None:
        class FlakyRegistry:
            def __init__(self) -> None:
                self.calls = 0

            async def purge_expired(self) -> int:
                self.calls += 1
                raise RuntimeError("boom")

        registry = FlakyRegistry()
        sweeper = asyncio.create_task(_ttl_sweeper(registry, 0.01))  # type: ignore[arg-type]
        try:
            await asyncio.sleep(2.5)
            assert registry.calls >= 2
            assert not sweeper.done()
        finally:
            sweeper.cancel()
            with pytest.raises(asyncio.CancelledError):
                await sweeper


class TestMarkFinished:
    async def test_marks_an_entry_that_never_reached_set_result(self) -> None:
        registry = ScanRegistry(ttl_seconds=0.01)
        await registry.register(ScanEntry(scan_id="z"))
        registry.mark_finished("z")
        entry = await registry.get("z")
        assert entry is not None
        assert entry.finished_at is not None

    async def test_unknown_id_is_a_no_op(self) -> None:
        registry = ScanRegistry()
        registry.mark_finished("missing")


class TestThreadStepCancellation:
    """A cancelled thread step must not delete the tree underneath it."""

    async def test_cleanup_waits_for_the_thread(self, tmp_path: Path) -> None:
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        (work_dir / "file.txt").write_text("x")
        cleanup_state = [False]
        release = threading.Event()

        def worker() -> None:
            release.wait(5)
            (work_dir / "late.txt").write_text("late")

        task = asyncio.ensure_future(
            getattr(routes, "_await_thread_step")(
                asyncio.to_thread(worker), work_dir, cleanup_state
            )
        )
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cleanup_state[0] is True
        assert (work_dir / "file.txt").exists()
        release.set()
        for _ in range(200):
            if not work_dir.exists():
                break
            await asyncio.sleep(0.02)
        assert not work_dir.exists()

    async def test_cancelled_thread_step_defers_on_cancel_callback(
        self, tmp_path: Path
    ) -> None:
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        cleanup_state = [False]
        release = threading.Event()
        releases: list[bool] = []

        def worker() -> None:
            release.wait(5)

        task = asyncio.ensure_future(
            getattr(routes, "_await_thread_step")(
                asyncio.to_thread(worker),
                work_dir,
                cleanup_state,
                on_cancel=lambda: releases.append(True),
            )
        )
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert releases == []
        release.set()
        for _ in range(200):
            if releases:
                break
            await asyncio.sleep(0.02)
        assert releases == [True]


class TestUploadBudgets:
    @staticmethod
    def test_budgets_match_reader_total_cap() -> None:
        assert uploads.MAX_ARCHIVE_BYTES == 100_000_000
        assert uploads.MAX_EXTRACTED_BYTES == 100_000_000
        assert uploads.MAX_MEMBER_BYTES == 100_000_000
        assert uploads.MAX_EXTRACTED_BYTES == SkillContextBuilder.MAX_TOTAL_SCAN_SIZE


def _write_flow_dir(directory: Path) -> None:
    """Copy both bundled flows into *directory* under the agreed names."""
    from security_skill_scan.core.orchestrator import (
        DEFAULT_FLOW_PATH,
        PACKAGE_FLOW_PATH,
    )

    for source in (DEFAULT_FLOW_PATH, PACKAGE_FLOW_PATH):
        (directory / source.name).write_text(source.read_text(), encoding="utf-8")


def _zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("SKILL.md", "# demo\n")
    return buffer.getvalue()


class TestBackgroundExtraction:
    """Extraction and the scan run after the POST has returned."""

    async def test_corrupt_archive_becomes_a_failed_result(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def stub_scan(target: str, **_kwargs: object) -> ScanResult:
            raise AssertionError("the scan must not run for a corrupt archive")

        app = create_app(stage_registry={})
        app.state.endpoints = {
            kind: replace(spec, scan=stub_scan)
            for kind, spec in app.state.endpoints.items()
        }
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/scans",
                files={"file": ("bad.zip", b"not a zip", "application/zip")},
            )
            # The archive is only checked in the background, so the request
            # itself succeeds and the failure shows up on the result.
            assert resp.status_code == 202
            scan_id = resp.json()["scan_id"]
            body: dict[str, object] = {}
            for _ in range(200):
                body = (await client.get(f"/scans/{scan_id}")).json()
                if "status" in body and body["status"] != "running":
                    break
                await asyncio.sleep(0.01)
        assert body["status"] == "failed"
        assert str(body["error"]).startswith("invalid_archive")

    async def test_post_returns_before_the_scan_finishes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = asyncio.Event()
        started = asyncio.Event()

        async def stub_scan(target: str, **_kwargs: object) -> ScanResult:
            started.set()
            await gate.wait()
            return _result("stub")

        app = create_app(stage_registry={})
        app.state.endpoints = {
            kind: replace(spec, scan=stub_scan)
            for kind, spec in app.state.endpoints.items()
        }
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/scans",
                files={"file": ("skill.zip", _zip_bytes(), "application/zip")},
            )
            assert resp.status_code == 202
            scan_id = resp.json()["scan_id"]
            await asyncio.wait_for(started.wait(), timeout=5)
            running = (await client.get(f"/scans/{scan_id}")).json()
            assert running["status"] == "running"
            gate.set()
            body: dict[str, object] = {}
            for _ in range(200):
                body = (await client.get(f"/scans/{scan_id}")).json()
                if body.get("status") == "completed":
                    break
                await asyncio.sleep(0.01)
            assert body["status"] == "completed"

    async def test_live_audit_redacts_server_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        started = asyncio.Event()
        release = asyncio.Event()
        observed: list[str] = []

        async def stub_scan(target: str, **kwargs: object) -> ScanResult:
            observed.append(target)
            event = AuditEvent(
                timestamp=time.time(),
                event_type="scan_started",
                scan_id="stub",
                skill_dir_hash="",
                payload={"skill_dir": target, "nested": [target]},
            )
            subscribers = kwargs["subscribers"]
            for subscriber in subscribers:
                subscriber.on_event(event)
            started.set()
            await release.wait()
            return _result("stub")

        app = create_app(stage_registry={})
        app.state.endpoints = {
            kind: replace(spec, scan=stub_scan)
            for kind, spec in app.state.endpoints.items()
        }
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/scans",
                files={"file": ("skill.zip", _zip_bytes(), "application/zip")},
            )
            assert resp.status_code == 202
            scan_id = resp.json()["scan_id"]
            await asyncio.wait_for(started.wait(), timeout=5)
            audit = (await client.get(f"/scans/{scan_id}/audit")).json()
            rendered = str(audit)
            assert observed
            assert observed[0] not in rendered
            assert "<target_dir>" in rendered
            release.set()
            for _ in range(200):
                body = (await client.get(f"/scans/{scan_id}")).json()
                if body.get("status") == "completed":
                    break
                await asyncio.sleep(0.01)
            assert body["status"] == "completed"


class TestUploadRejection:
    """Uploads that cannot be stored are rejected before the 202."""

    async def test_an_empty_upload_returns_400(self) -> None:
        app = create_app(stage_registry={})
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/scans", files={"file": ("empty.zip", b"", "application/zip")}
            )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_archive"


class TestTtlOverHttp:
    @staticmethod
    def test_expired_result_disappears_from_get(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The lifespan sweeper really removes results reachable over HTTP."""

        async def fake_scan(skill_dir: str, **_kwargs: object) -> ScanResult:
            return ScanResult(
                skill_dir=skill_dir,
                dir_hash="",
                risks=[],
                overall_risk_level="none",
                overall_confidence=0.0,
                audit_log=[],
                stage_durations={},
                flow_used="default_flow",
            )

        app = create_app(
            stage_registry={}, scan_registry_ttl_seconds=0.05
        )
        app.state.endpoints = {
            kind: replace(spec, scan=fake_scan)
            for kind, spec in app.state.endpoints.items()
        }
        with TestClient(app) as client:
            resp = client.post(
                "/scans",
                files={"file": ("skill.zip", _zip_bytes(), "application/zip")},
            )
            assert resp.status_code == 202, resp.text
            scan_id = resp.json()["scan_id"]
            for _ in range(200):
                if client.get(f"/scans/{scan_id}").status_code == 200:
                    break
                time.sleep(0.01)
            assert client.get(f"/scans/{scan_id}").status_code == 200
            # The sweeper interval is clamped to >= 1s, so wait past one tick.
            # Inspect the registry: ``get()`` purges lazily, so only the
            # mapping proves the background sweeper actually ran.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if scan_id not in getattr(app.state.scan_registry, "_scans"):
                    break
                time.sleep(0.1)
            assert scan_id not in getattr(app.state.scan_registry, "_scans")
            assert client.get(f"/scans/{scan_id}").status_code == 404
