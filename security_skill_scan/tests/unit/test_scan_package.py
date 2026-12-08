"""The ``scan_package`` entry point — the front door for a package target.

A package is a target with no declaration document of its own: a tool a host
installs and invokes, not instructions a model reads.  The caller says so by
calling ``scan_package``; the scanner never guesses the kind from the
directory's content.

``scan_package`` runs ``package_flow`` — the same engine minus the text-side
stages, because a package's ``README.md`` never enters a model's context.

The tests below pin the selected flow, the declaration document, the
directory-level rejections, and the behaviour of a package that carries no
``README.md`` at all.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from security_skill_scan import scan_package
from security_skill_scan.audit import SyncCallback
from security_skill_scan.stages.summary_stage import configure_summary


@pytest.fixture(autouse=True)
def _restore_default_summary() -> Iterator[None]:
    """A scan loads a summary config into module state.

    Restore the default afterwards so a later test module is not scored
    against another target kind's buckets.
    """
    yield
    configure_summary()


def _make_package(root: Path) -> Path:
    """A package target: a README plus a source file."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Acme\n\nA tool package.\n")
    (root / "tool.py").write_text("import json\nprint(json.dumps({}))\n")
    return root


def _write_user_flow(
    root: Path,
    stages: list[dict],
    name: str = "user_flow.yaml",
) -> Path:
    """Write a user flow YAML into *root* and return its path."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    path.write_text(
        yaml.safe_dump(
            {"schema_version": 1, "extends": "default", "stages": stages},
        ),
    )
    return path


class TestPackageTarget:
    """A package target runs the package flow."""

    @pytest.mark.asyncio
    async def test_target_kind_is_package(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        result = await scan_package(pkg)
        assert result.target_kind == "package"
        assert Path(result.skill_dir) == pkg.resolve()

    @pytest.mark.asyncio
    async def test_flow_used_is_the_package_flow(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        result = await scan_package(pkg)
        assert result.flow_used == "package_flow"

    @pytest.mark.asyncio
    async def test_declaration_doc_is_readme(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        result = await scan_package(pkg)
        assert result.declaration_doc == "README.md"

    @pytest.mark.asyncio
    async def test_text_side_stages_are_present(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        result = await scan_package(pkg)
        assert "regex_txt" in result.stage_durations
        assert "llm_discovery_text" in result.stage_durations
        assert "llm_validate" in result.stage_durations

    @pytest.mark.asyncio
    async def test_code_side_stages_are_kept(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        result = await scan_package(pkg)
        assert {
            "regex_code",
            "semgrep",
            "llm_discovery_code",
            "llm_tp4",
            "file_integrity",
            "code_validate",
            "summary",
        } <= set(result.stage_durations)


class _FakeLLMClient:
    """Deterministic stand-in so the package flow reaches the README check."""

    async def chat(self, **_kwargs: object) -> str:
        return "[]"

    async def __aenter__(self) -> "_FakeLLMClient":
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None


class TestPackageWithoutReadme:
    """A package need not declare itself at all."""

    @pytest.mark.asyncio
    async def test_the_scan_still_completes(self, tmp_path: Path) -> None:
        """No ``README.md`` is not a crash — the declaration document is simply
        absent, and the stages that need it skip with a warning.
        """
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "tool.py").write_text("import json\nprint(json.dumps({}))\n")

        result = await scan_package(pkg)

        assert result.target_kind == "package"
        assert result.flow_used == "package_flow"
        assert result.declaration_doc == "README.md"
        assert "llm_tp4" in result.stage_durations

    @pytest.mark.asyncio
    async def test_llm_tp4_skips_with_a_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The declared-vs-code cross-check is skipped, audibly."""
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "tool.py").write_text("import json\nprint(json.dumps({}))\n")

        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: {
                "base_url": "http://localhost:8000/v1",
                "api_key": "test-key",
                "model": "test-model",
                "max_concurrency": 1,
                "timeout_seconds": 30,
            },
        )
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.LLMClient",
            lambda **_kwargs: _FakeLLMClient(),
        )

        result = await scan_package(pkg)

        warnings = [
            e
            for e in result.audit_log
            if e.event_type == "stage_warning" and e.stage_name == "llm_tp4"
        ]
        assert warnings, "llm_tp4 did not report that it skipped"
        assert any("declaration document" in str(e.payload) for e in warnings)

    @pytest.mark.asyncio
    async def test_no_stage_failed(self, tmp_path: Path) -> None:
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "tool.py").write_text("import json\nprint(json.dumps({}))\n")

        result = await scan_package(pkg)

        failed = [e for e in result.audit_log if e.event_type == "stage_failed"]
        assert failed == []


class TestInvalidTargets:
    """Only a directory can be scanned."""

    @pytest.mark.asyncio
    async def test_missing_directory_raises_not_a_directory_error(
        self, tmp_path: Path
    ) -> None:
        missing = tmp_path / "nope"
        with pytest.raises(NotADirectoryError):
            await scan_package(missing)

    @pytest.mark.asyncio
    async def test_file_target_raises_not_a_directory_error(self, tmp_path: Path) -> None:
        target = tmp_path / "a_file.txt"
        target.write_text("not a directory\n")
        with pytest.raises(NotADirectoryError):
            await scan_package(target)


class TestAuditStream:
    """The subscriber list receives the audit event stream."""

    @pytest.mark.asyncio
    async def test_subscribers_receive_the_event_stream(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        events: list = []
        await scan_package(pkg, subscribers=[SyncCallback(events.append)])
        assert events
        types = [e.event_type for e in events]
        assert "scan_started" in types
        assert "scan_completed" in types
        assert "stage_started" in types
        assert "stage_completed" in types

    @pytest.mark.asyncio
    async def test_every_event_carries_the_same_scan_id(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        events: list = []
        await scan_package(
            pkg,
            subscribers=[SyncCallback(events.append)],
            scan_id="scan-42",
        )
        assert events
        assert {e.scan_id for e in events} == {"scan-42"}


class TestUserFlow:
    """An explicit user flow is honoured and reported."""

    @pytest.mark.asyncio
    async def test_user_flow_is_reported_in_flow_used(self, tmp_path: Path) -> None:
        pkg = _make_package(tmp_path / "pkg")
        user_flow = _write_user_flow(
            tmp_path / "flows",
            [
                {"name": "semgrep", "type": "sync"},
                {"name": "regex_txt", "type": "sync"},
            ],
        )
        result = await scan_package(pkg, user_flow=user_flow)
        assert result.flow_used == str(user_flow)
        assert result.target_kind == "package"
        assert "regex_txt" in result.stage_durations
        assert "regex_code" in result.stage_durations
