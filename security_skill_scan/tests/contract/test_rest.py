"""Contract tests for the Scan REST API.

Tests the REST endpoints using ``httpx.AsyncClient`` with
``ASGITransport`` against a live ``FastAPI`` application.

Spec §8.2 — Endpoints:
- ``GET /health`` — health check
- ``POST /scans`` — start a **skill** scan (async, returns 202)
- ``POST /package-scans`` — start a **package** scan (async, returns 202)
- ``GET /scans/{scan_id}`` — get scan result
- ``GET /scans/{scan_id}/audit`` — get audit log
- ``GET /scans/{scan_id}/audit/stream`` — SSE audit stream (in test_sse.py)

The two POST endpoints are the caller's explicit declaration of the target
kind; nothing server-side sniffs the directory and no manifest is consulted.
"""

from __future__ import annotations

import asyncio
import io
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport
from security_skill_scan.api import create_app
from security_skill_scan.api.registry import ScanEntry
from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.types import ScanResult

# Path to the example clean skill (used as a valid scan target)
_EXAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "examples"
_CLEAN_SKILL = _EXAMPLES_DIR / "clean_skill"


def _zip_dir(root: Path) -> io.BytesIO:
    """Return a ZIP of *root* as an in-memory multipart upload."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in root.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(root))
    buffer.seek(0)
    return buffer


async def _post_target(
    client: httpx.AsyncClient, path: str, root: Path, **data: str
) -> httpx.Response:
    """POST an archive to a scan endpoint, optionally with form fields."""
    return await client.post(
        path,
        files={"file": ("target.zip", _zip_dir(root), "application/zip")},
        data=data,
    )


@pytest.fixture
def app() -> FastAPI:
    """Create a fresh FastAPI application for each test."""
    return create_app()


@pytest.fixture
def client(app: FastAPI) -> httpx.AsyncClient:  # type: ignore[misc]
    """Create an ``httpx.AsyncClient`` backed by ``ASGITransport``."""
    transport = ASGITransport(app=app)
    client = httpx.AsyncClient(transport=transport, base_url="http://test")
    return client


class TestPathRedaction:
    """Public payloads must not leak server-side paths."""

    @staticmethod
    def test_resolved_target_and_none_are_redacted(tmp_path: Path) -> None:
        from types import SimpleNamespace

        from security_skill_scan.api.routes import (
            _redact_paths,
            _scan_path_replacements,
        )

        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real, target_is_directory=True)
        work = tmp_path / "work"
        work.mkdir()
        spec = SimpleNamespace(
            default_flow=tmp_path / "flow.yaml", flow_used="default_flow"
        )
        replacements = _scan_path_replacements(link, work, spec)
        assert _redact_paths(str(real.resolve()), replacements) == "<target_dir>"
        assert _redact_paths(None, replacements) is None


# ═══════════════════════════════════════════════════════════════════════════
#  GET /health
# ═══════════════════════════════════════════════════════════════════════════


class TestHealth:
    """GET /health — health check endpoint."""

    async def test_returns_200_and_status_ok(self, client: httpx.AsyncClient) -> None:
        """Health check should return 200 with ``{"status": "ok"}``."""
        resp = await client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data == {"status": "ok"}


# ═══════════════════════════════════════════════════════════════════════════
#  POST /scans
# ═══════════════════════════════════════════════════════════════════════════


class TestCreateScan:
    """POST /scans — start a new scan."""

    async def test_invalid_archive_is_accepted_then_fails(
        self, client: httpx.AsyncClient
    ) -> None:
        """A non-ZIP upload is accepted, then fails with invalid_archive.

        Extraction runs in the background, so the archive cannot be judged on
        the request path any more.
        """
        resp = await client.post(
            "/scans",
            files={"file": ("not-a.zip", b"not a zip", "application/zip")},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        body: dict[str, object] = {}
        for _ in range(200):
            body = (await client.get(f"/scans/{scan_id}")).json()
            if body.get("status") not in (None, "running"):
                break
            await asyncio.sleep(0.01)
        assert body["status"] == "failed"
        assert str(body["error"]).startswith("invalid_archive")

    async def test_valid_archive_returns_202_and_scan_id(
        self, client: httpx.AsyncClient
    ) -> None:
        """POST with a valid ZIP should return 202 + scan_id."""
        resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        assert resp.status_code == 202
        data = resp.json()
        assert "scan_id" in data
        assert isinstance(data["scan_id"], str)
        assert len(data["scan_id"]) > 0

    async def test_returns_different_scan_ids(
        self, client: httpx.AsyncClient
    ) -> None:
        """Two POSTs should return different scan IDs."""
        resp1 = await _post_target(client, "/scans", _CLEAN_SKILL)
        resp2 = await _post_target(client, "/scans", _CLEAN_SKILL)
        assert resp1.json()["scan_id"] != resp2.json()["scan_id"]


# ═══════════════════════════════════════════════════════════════════════════
#  POST /scans — one endpoint for skills and packages
# ═══════════════════════════════════════════════════════════════════════════


class TestCreateScanTargetKinds:
    """The endpoint declares the kind — both endpoints take the same body."""

    async def test_package_target_is_accepted(self, client: httpx.AsyncClient, tmp_path: Path) -> None:
        pkg = tmp_path / "pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# Acme\n")
        (pkg / "src" / "t.py").write_text("x = 1\n")

        resp = await _post_target(client, "/package-scans", pkg)
        assert resp.status_code == 202
        assert resp.json()["scan_id"]

    async def test_missing_file_returns_422(self, client: httpx.AsyncClient) -> None:
        resp = await client.post("/scans")
        assert resp.status_code == 422

    async def test_missing_file_returns_422_on_package_endpoint(
        self, client: httpx.AsyncClient
    ) -> None:
        resp = await client.post("/package-scans")
        assert resp.status_code == 422

    async def test_skill_endpoint_declares_skill_vocabulary(
        self, client: httpx.AsyncClient
    ) -> None:
        """``POST /scans`` reports skill / default_flow in its 202 payload."""
        resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        assert resp.status_code == 202
        data = resp.json()
        assert data["target_kind"] == "skill"
        assert data["flow_used"] == "default_flow"
        assert data["scan_id"]

    async def test_package_endpoint_declares_package_vocabulary(
        self, client: httpx.AsyncClient, tmp_path: Path
    ) -> None:
        """``POST /package-scans`` reports package / package_flow."""
        pkg = tmp_path / "pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# Acme\n")
        (pkg / "src" / "t.py").write_text("x = 1\n")

        resp = await _post_target(client, "/package-scans", pkg)
        assert resp.status_code == 202
        data = resp.json()
        assert data["target_kind"] == "package"
        assert data["flow_used"] == "package_flow"
        assert data["scan_id"]

    async def test_endpoints_issue_distinct_scan_ids(
        self, client: httpx.AsyncClient, tmp_path: Path
    ) -> None:
        """A skill scan and a package scan are separate registry entries."""
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "README.md").write_text("# Acme\n")

        skill_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        pkg_resp = await _post_target(client, "/package-scans", pkg)
        assert skill_resp.json()["scan_id"] != pkg_resp.json()["scan_id"]


# ═══════════════════════════════════════════════════════════════════════════
#  GET /scans/{scan_id}
# ═══════════════════════════════════════════════════════════════════════════


class TestGetScan:
    """GET /scans/{scan_id} — retrieve scan result."""

    async def test_missing_scan_id_returns_404(
        self, client: httpx.AsyncClient
    ) -> None:
        """GET with a non-existent scan_id should return 404."""
        resp = await client.get("/scans/nonexistent-scan-id")
        assert resp.status_code == 404
        data = resp.json()
        assert data["error"] == "scan_not_found"

    async def test_returns_scan_result_after_completion(
        self, client: httpx.AsyncClient
    ) -> None:
        """After a scan completes, GET should return the ScanResult."""
        # Start scan
        create_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        scan_id = create_resp.json()["scan_id"]

        # Wait for scan to complete (max 30s)
        result = None
        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200 and "risks" in resp.json():
                result = resp.json()
                break

        assert result is not None, "Scan did not complete within timeout"
        assert result["skill_dir"].startswith("<target_dir>")
        assert "/tmp/" not in str(result)
        assert "dir_hash" in result
        assert len(result["dir_hash"]) == 64  # sha256 hex
        assert isinstance(result["risks"], list)
        assert result["overall_risk_level"] in (
            "none", "low", "medium", "high", "critical"
        )
        assert isinstance(result["stage_durations"], dict)
        assert result["flow_used"] == "default_flow"
        assert result["target_kind"] == "skill"

    async def test_package_result_carries_package_vocabulary(
        self, client: httpx.AsyncClient, tmp_path: Path
    ) -> None:
        """The package endpoint's ScanResult reports package / package_flow."""
        pkg = tmp_path / "pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# Acme\n")
        (pkg / "src" / "t.py").write_text("x = 1\n")

        create_resp = await _post_target(client, "/package-scans", pkg)
        scan_id = create_resp.json()["scan_id"]

        result = None
        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200 and "risks" in resp.json():
                result = resp.json()
                break

        assert result is not None, "Scan did not complete within timeout"
        assert result["target_kind"] == "package"
        assert result["flow_used"] == "package_flow"

    async def test_audit_log_in_scan_result(
        self, client: httpx.AsyncClient
    ) -> None:
        """The scan result should contain audit_log."""
        create_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        scan_id = create_resp.json()["scan_id"]

        result = None
        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200 and "risks" in resp.json():
                result = resp.json()
                break

        assert result is not None
        assert "audit_log" in result
        assert len(result["audit_log"]) > 0

        # Check audit log contains required events
        event_types = {e["event_type"] for e in result["audit_log"]}
        assert "scan_started" in event_types
        assert "scan_completed" in event_types


# ═══════════════════════════════════════════════════════════════════════════
#  GET /scans/{scan_id}/audit
# ═══════════════════════════════════════════════════════════════════════════


class TestGetAudit:
    """GET /scans/{scan_id}/audit — retrieve audit log."""

    async def test_missing_scan_id_returns_404(
        self, client: httpx.AsyncClient
    ) -> None:
        """GET audit with non-existent scan_id should return 404."""
        resp = await client.get("/scans/nonexistent/audit")
        assert resp.status_code == 404
        data = resp.json()
        assert data["error"] == "scan_not_found"

    async def test_returns_audit_events(
        self, client: httpx.AsyncClient
    ) -> None:
        """GET audit should return the list of audit events."""
        create_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        scan_id = create_resp.json()["scan_id"]

        # Wait for scan to complete
        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200 and "risks" in resp.json():
                break

        # Get audit log
        audit_resp = await client.get(f"/scans/{scan_id}/audit")
        assert audit_resp.status_code == 200
        events = audit_resp.json()
        assert isinstance(events, list)
        assert len(events) > 0

        # Verify event structure
        event = events[0]
        assert "timestamp" in event
        assert "event_type" in event
        assert "scan_id" in event
        assert "skill_dir_hash" in event

        # Check for required event types
        event_types = {e["event_type"] for e in events}
        assert "scan_started" in event_types
        assert "scan_completed" in event_types


# ═══════════════════════════════════════════════════════════════════════════
#  DELETE /scans/{scan_id}
# ═══════════════════════════════════════════════════════════════════════════


class TestDeleteScan:
    """DELETE /scans/{scan_id} — cancel a running scan."""

    async def test_missing_scan_id_returns_404(
        self, client: httpx.AsyncClient
    ) -> None:
        resp = await client.delete("/scans/nonexistent-scan-id")
        assert resp.status_code == 404
        assert resp.json()["error"] == "scan_not_found"

    async def test_cancels_running_scan_and_unregisters(
        self, app: FastAPI, client: httpx.AsyncClient
    ) -> None:
        entry = ScanEntry(scan_id="running-scan")
        entry.task = asyncio.create_task(asyncio.sleep(60))
        await app.state.scan_registry.register(entry)

        resp = await client.delete("/scans/running-scan")
        assert resp.status_code == 204

        try:
            await entry.task
        except asyncio.CancelledError:
            pass
        else:  # pragma: no cover - cancellation must happen
            pytest.fail("DELETE did not cancel the running scan task")

        assert (await client.get("/scans/running-scan")).status_code == 404


class TestFailedScanResult:
    """A failed scan must be distinguishable from a clean scan."""

    async def test_oversized_skill_md_is_failed_and_reported_over_rest(
        self, client: httpx.AsyncClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TC-ZP-202: oversized SKILL.md fails, keeps the file_excluded trace
        and exposes the coverage-gap finding through REST GET."""
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in contract test")),
        )
        target = tmp_path / "skill"
        target.mkdir()
        (target / "SKILL.md").write_text("x" * 200, encoding="utf-8")
        (target / "tool.py").write_text("x = 1\n", encoding="utf-8")

        create_resp = await _post_target(client, "/scans", target)
        assert create_resp.status_code == 202
        scan_id = create_resp.json()["scan_id"]

        body: dict[str, object] = {}
        for _ in range(600):
            body = (await client.get(f"/scans/{scan_id}")).json()
            if body.get("status") in ("completed", "failed"):
                break
            await asyncio.sleep(0.05)

        assert body["status"] == "failed"
        assert "SKILL.md" in str(body["error"])
        assert "exceeds_file_size" in str(body["error"])
        risks = body["risks"]
        assert isinstance(risks, list)
        assert any(
            risk["rule_id"] == "file_integrity.file_size_exceeded"
            and risk["severity"] == "high"
            and risk["file_path"] == "SKILL.md"
            for risk in risks
        )
        audit_log = body["audit_log"]
        assert isinstance(audit_log, list)
        assert any(
            event["event_type"] == "file_excluded"
            and event["payload"].get("relative_path") == "SKILL.md"
            and event["payload"].get("reason") == "exceeds_file_size"
            for event in audit_log
        )

    async def test_failed_status_is_serialised(
        self, app: FastAPI, client: httpx.AsyncClient
    ) -> None:
        entry = ScanEntry(scan_id="failed-scan")
        entry.result = ScanResult(
            skill_dir="/tmp/skill",
            dir_hash="",
            risks=[],
            overall_risk_level="none",
            overall_confidence=0.0,
            audit_log=[],
            stage_durations={},
            flow_used="default_flow",
            target_kind="skill",
            status="failed",
            error="RuntimeError: boom",
        )
        entry.done = True
        await app.state.scan_registry.register(entry)

        resp = await client.get("/scans/failed-scan")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "failed"
        assert data["error"] == "RuntimeError: boom"


class TestFindingSerialization:
    """Public JSON carries only human-facing finding fields."""

    @staticmethod
    def _result() -> ScanResult:
        from security_skill_scan.core.types import Finding

        return ScanResult(
            skill_dir="/tmp/skill",
            dir_hash="hash",
            risks=[
                Finding(
                    rule_id="llm-D1",
                    severity="high",
                    confidence=0.9,
                    file_path="mcp.json",
                    line_number=3,
                    evidence="token=secret",
                    risk_point="plaintext token",
                    stage="llm_discovery_code",
                    category="mcp-plaintext-credential",
                    refers_to=("regex.secret",),
                    verdict="agree",
                )
            ],
            overall_risk_level="high",
            overall_confidence=0.9,
            audit_log=[],
            stage_durations={},
            flow_used="default_flow",
            target_kind="package",
        )

    @staticmethod
    def test_internal_fields_are_hidden_by_default(monkeypatch) -> None:
        from security_skill_scan.api import routes

        monkeypatch.setattr(routes, "_EXPOSE_INTERNAL_FINDING_FIELDS", False)

        risk = getattr(routes, "_serialize_result")(TestFindingSerialization._result())["risks"][0]

        assert set(risk) == {
            "rule_id",
            "severity",
            "confidence",
            "file_path",
            "line_number",
            "evidence",
            "risk_point",
            "category",
        }
        assert "stage" not in risk
        assert "refers_to" not in risk
        assert "verdict" not in risk
        assert "internal" not in risk

    @staticmethod
    def test_internal_layer_is_opt_in(monkeypatch) -> None:
        from security_skill_scan.api import routes

        monkeypatch.setattr(routes, "_EXPOSE_INTERNAL_FINDING_FIELDS", True)

        risk = getattr(routes, "_serialize_result")(TestFindingSerialization._result())["risks"][0]

        assert risk["internal"] == {
            "stage": "llm_discovery_code",
            "refers_to": ["regex.secret"],
            "verdict": "agree",
        }
