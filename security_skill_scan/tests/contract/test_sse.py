"""Contract tests for the SSE audit stream endpoint.

Tests ``GET /scans/{scan_id}/audit/stream`` which returns a
``text/event-stream`` of ``AuditEvent`` instances using
``sse_starlette``.

Spec §8.2 — SSE endpoint:
- ``GET /scans/{scan_id}/audit/stream`` → ``text/event-stream``
- Streams audit events as they are emitted by the scan orchestrator
- Past events are sent immediately on connect

The stream itself is identical for both target kinds; only the POST that
creates the scan differs (``/scans`` for a skill, ``/package-scans`` for a
package).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import zipfile
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport
from security_skill_scan.api import create_app
from security_skill_scan.api.sse import audit_stream_generator
from security_skill_scan.core.types import AuditEvent

_EXAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "examples"
_CLEAN_SKILL = _EXAMPLES_DIR / "clean_skill"


def _zip_dir(root: Path) -> io.BytesIO:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in root.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(root))
    buffer.seek(0)
    return buffer


async def _post_target(
    client: httpx.AsyncClient, path: str, root: Path
) -> httpx.Response:
    return await client.post(
        path,
        files={"file": ("target.zip", _zip_dir(root), "application/zip")},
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


# ═══════════════════════════════════════════════════════════════════════════
#  GET /scans/{scan_id}/audit/stream
# ═══════════════════════════════════════════════════════════════════════════


class TestAuditStream:
    """GET /scans/{scan_id}/audit/stream — SSE audit stream."""

    async def test_missing_scan_id_returns_404(
        self, client: httpx.AsyncClient
    ) -> None:
        """SSE with non-existent scan_id should return 404."""
        resp = await client.get("/scans/nonexistent/audit/stream")
        assert resp.status_code == 404
        data = resp.json()
        assert data["error"] == "scan_not_found"

    async def test_streams_audit_events(
        self, client: httpx.AsyncClient
    ) -> None:
        """SSE should stream audit events as they occur.

        Starts a scan and connects to the SSE endpoint.  Verifies that
        at least ``scan_started`` and ``scan_completed`` events are
        received.
        """
        # Start scan
        create_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        scan_id = create_resp.json()["scan_id"]

        # Connect to SSE stream
        async with client.stream(
            "GET", f"/scans/{scan_id}/audit/stream"
        ) as response:
            assert response.status_code == 200
            assert (
                response.headers.get("content-type", "")
                == "text/event-stream; charset=utf-8"
                or response.headers.get("content-type", "")
                == "text/event-stream"
            )

            # Collect events from the SSE stream
            events: list[dict] = []
            event_types: set[str] = set()

            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data_str = line[len("data: "):]
                    try:
                        event = json.loads(data_str)
                        events.append(event)
                        event_types.add(event.get("event_type", ""))
                    except json.JSONDecodeError:
                        pass

                # Stop after receiving scan_completed
                if "scan_completed" in event_types:
                    break

                # Safety: stop after 30 seconds
                if len(events) > 200:
                    break

            # Verify we received the key events
            assert "scan_started" in event_types, (
                f"Missing scan_started. Got events: {event_types}"
            )
            assert "scan_completed" in event_types, (
                f"Missing scan_completed. Got events: {event_types}"
            )

            # Verify event structure
            for event in events:
                assert "event_type" in event
                assert "scan_id" in event
                assert "timestamp" in event
                assert event["scan_id"] == scan_id

    async def test_streams_audit_events_for_a_package_scan(
        self, client: httpx.AsyncClient, tmp_path: Path
    ) -> None:
        """``POST /package-scans`` starts a scan whose audit log streams the same.

        The target kind comes from the endpoint the caller chose, not from
        inspecting the directory.
        """
        pkg = tmp_path / "pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# Acme\n")
        (pkg / "src" / "t.py").write_text("x = 1\n")

        create_resp = await _post_target(client, "/package-scans", pkg)
        assert create_resp.status_code == 202
        assert create_resp.json()["target_kind"] == "package"
        assert create_resp.json()["flow_used"] == "package_flow"
        scan_id = create_resp.json()["scan_id"]
        scan_id = create_resp.json()["scan_id"]

        async with client.stream(
            "GET", f"/scans/{scan_id}/audit/stream"
        ) as response:
            assert response.status_code == 200

            events: list[dict] = []
            event_types: set[str] = set()

            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    try:
                        event = json.loads(line[len("data: "):])
                    except json.JSONDecodeError:
                        continue
                    events.append(event)
                    event_types.add(event.get("event_type", ""))

                if "scan_completed" in event_types:
                    break
                if len(events) > 200:
                    break

            assert "scan_started" in event_types, (
                f"Missing scan_started. Got events: {event_types}"
            )
            assert "scan_completed" in event_types, (
                f"Missing scan_completed. Got events: {event_types}"
            )
            for event in events:
                assert event["scan_id"] == scan_id

    async def test_replayed_past_event_is_dropped_but_live_duplicate_kept(
        self,
    ) -> None:
        event = AuditEvent(
            timestamp=1.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"rule_id": "same"},
            sequence=0,
        )
        same_payload = asdict(event)
        live_duplicate = {**same_payload, "sequence": 1}
        queue: asyncio.Queue[dict] = asyncio.Queue()
        queue.put_nowait(same_payload)
        queue.put_nowait(live_duplicate)

        class _Request:
            @staticmethod
            async def is_disconnected() -> bool:
                return False

        class _Registry:
            @staticmethod
            async def get(_scan_id: str) -> SimpleNamespace:
                return SimpleNamespace(done=True)

        received: list[dict] = []
        async for item in audit_stream_generator(
            bridge=None,
            request=_Request(),  # type: ignore[arg-type]
            past_events=[event],
            queue=queue,
            registry=_Registry(),  # type: ignore[arg-type]
            scan_id="s",
        ):
            received.append(item)

        assert len(received) == 2
        assert json.loads(received[0]["data"])["sequence"] == 0
        assert json.loads(received[1]["data"])["sequence"] == 1

    async def test_queue_event_missing_from_snapshot_is_not_dropped(
        self,
    ) -> None:
        """A queue event whose sequence was never snapshotted must still stream.

        The snapshot is not guaranteed to be a contiguous prefix: the queue
        can contain a lower sequence that the collector had not included in
        ``past_events`` yet.  A sequence watermark would drop it.
        """
        snapshot_event = AuditEvent(
            timestamp=1.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"rule_id": "already-snapshotted"},
            sequence=1,
        )
        missing_from_snapshot = AuditEvent(
            timestamp=2.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"rule_id": "only-in-queue"},
            sequence=0,
        )
        replayed_snapshot = AuditEvent(
            timestamp=1.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"rule_id": "already-snapshotted"},
            sequence=1,
        )
        queue: asyncio.Queue[dict] = asyncio.Queue()
        queue.put_nowait(asdict(missing_from_snapshot))
        queue.put_nowait(asdict(replayed_snapshot))

        class _Request:
            @staticmethod
            async def is_disconnected() -> bool:
                return False

        class _Registry:
            @staticmethod
            async def get(_scan_id: str) -> SimpleNamespace:
                return SimpleNamespace(done=True)

        received: list[dict] = []
        async for item in audit_stream_generator(
            bridge=None,
            request=_Request(),  # type: ignore[arg-type]
            past_events=[snapshot_event],
            queue=queue,
            registry=_Registry(),  # type: ignore[arg-type]
            scan_id="s",
        ):
            received.append(item)

        sequences = [json.loads(item["data"])["sequence"] for item in received]
        assert sequences == [1, 0]

    @staticmethod
    def test_event_signature_matches_between_event_and_payload() -> None:
        from security_skill_scan.api.sse import _event_signature

        event = AuditEvent(
            timestamp=1.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"rule_id": "x"},
            sequence=7,
        )

        assert _event_signature(event) == _event_signature(asdict(event))

    async def test_mixed_key_payload_streams_from_snapshot_and_queue(
        self,
    ) -> None:
        snapshot_event = AuditEvent(
            timestamp=1.0,
            event_type="stage_started",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"counts": {1: "one", "1": "string"}},
            sequence=1,
        )
        live_event = AuditEvent(
            timestamp=2.0,
            event_type="stage_started",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"counts": {2: "two", "2": "string"}},
            sequence=2,
        )
        queue: asyncio.Queue[dict] = asyncio.Queue()
        queue.put_nowait(asdict(snapshot_event))
        queue.put_nowait(asdict(live_event))

        class _Request:
            @staticmethod
            async def is_disconnected() -> bool:
                return False

        class _Registry:
            @staticmethod
            async def get(_scan_id: str) -> SimpleNamespace:
                return SimpleNamespace(done=True)

        received: list[dict] = []
        async for item in audit_stream_generator(
            bridge=None,
            request=_Request(),  # type: ignore[arg-type]
            past_events=[snapshot_event],
            queue=queue,
            registry=_Registry(),  # type: ignore[arg-type]
            scan_id="s",
        ):
            received.append(item)

        sequences = [json.loads(item["data"])["sequence"] for item in received]
        assert sequences == [1, 2]

    async def test_bad_snapshot_event_is_skipped_and_stream_continues(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _Bridge:
            unregistered = False

            def unregister(self, _callback: object) -> None:
                self.unregistered = True

        class _Request:
            @staticmethod
            async def is_disconnected() -> bool:
                return False

        bad = AuditEvent(
            timestamp=1.0,
            event_type="finding_emitted",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="regex",
            payload={"bad": object()},
        )
        good = AuditEvent(
            timestamp=2.0,
            event_type="scan_completed",
            scan_id="s",
            skill_dir_hash="h",
            stage_name="",
            payload={"findings": 1},
        )

        def _signature(event: object) -> str:
            if event is bad:
                raise ValueError("unserializable")
            return "good"

        monkeypatch.setattr(
            "security_skill_scan.api.sse._event_signature", _signature
        )
        bridge = _Bridge()
        received: list[dict[str, str]] = []
        async for item in audit_stream_generator(
            bridge=bridge,  # type: ignore[arg-type]
            request=_Request(),  # type: ignore[arg-type]
            past_events=[bad, good],
            queue=None,
            sse_callback=object(),
            scan_done=True,
        ):
            received.append(item)

        assert [item["event"] for item in received] == ["scan_completed"]
        assert bridge.unregistered

    async def test_bad_queue_event_does_not_stop_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _Request:
            @staticmethod
            async def is_disconnected() -> bool:
                return False

        class _Registry:
            @staticmethod
            async def get(_scan_id: str) -> SimpleNamespace:
                return SimpleNamespace(done=True)

        bad = {"event_type": "finding_emitted", "payload": {"bad": object()}}
        good = {"event_type": "scan_completed", "payload": {"findings": 1}}
        queue: asyncio.Queue[dict] = asyncio.Queue()
        queue.put_nowait(bad)
        queue.put_nowait(good)

        def _signature(event: object) -> str:
            if event is bad:
                raise ValueError("unserializable")
            return "good"

        monkeypatch.setattr(
            "security_skill_scan.api.sse._event_signature", _signature
        )
        received: list[dict[str, str]] = []
        async for item in audit_stream_generator(
            bridge=None,
            request=_Request(),  # type: ignore[arg-type]
            past_events=[],
            queue=queue,
            registry=_Registry(),  # type: ignore[arg-type]
            scan_id="s",
        ):
            received.append(item)

        assert [item["event"] for item in received] == [
            "finding_emitted",
            "scan_completed",
        ]

    async def test_past_events_sent_on_connect(
        self, client: httpx.AsyncClient
    ) -> None:
        """Events emitted before SSE connect should be sent on connect.

        This test starts a scan, waits for completion, then connects
        to the SSE stream and verifies all events are received.
        """
        # Start scan and wait for completion
        create_resp = await _post_target(client, "/scans", _CLEAN_SKILL)
        scan_id = create_resp.json()["scan_id"]

        # Wait for scan to complete
        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200:
                break

        # Connect to SSE stream (scan is already done)
        async with client.stream(
            "GET", f"/scans/{scan_id}/audit/stream"
        ) as response:
            assert response.status_code == 200

            events: list[dict] = []
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data_str = line[len("data: "):]
                    try:
                        event = json.loads(data_str)
                        events.append(event)
                    except json.JSONDecodeError:
                        pass

                # The stream should end quickly since scan is done
                # (no more events).  Collect up to 100 events or timeout.
                if len(events) > 0 and response.is_closed:
                    break

                if len(events) >= 100:
                    break

            assert len(events) > 0
            event_types = {e.get("event_type") for e in events}
            assert "scan_started" in event_types
            assert "scan_completed" in event_types

    async def test_past_events_sent_on_connect_for_a_package_scan(
        self, client: httpx.AsyncClient, tmp_path: Path
    ) -> None:
        """A completed package scan replays its whole audit log on connect."""
        pkg = tmp_path / "pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# Acme\n")
        (pkg / "src" / "t.py").write_text("x = 1\n")

        create_resp = await _post_target(client, "/package-scans", pkg)
        scan_id = create_resp.json()["scan_id"]

        for _ in range(60):
            await asyncio.sleep(0.5)
            resp = await client.get(f"/scans/{scan_id}")
            if resp.status_code == 200:
                break

        async with client.stream(
            "GET", f"/scans/{scan_id}/audit/stream"
        ) as response:
            assert response.status_code == 200

            events: list[dict] = []
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    with contextlib.suppress(json.JSONDecodeError):
                        events.append(json.loads(line[len("data: "):]))
                if len(events) >= 100 or (events and response.is_closed):
                    break

            assert len(events) > 0
            event_types = {e.get("event_type") for e in events}
            assert "scan_started" in event_types
            assert "scan_completed" in event_types
