"""FastAPI application factory for the skill scan REST API.

Spec §11 — fail-fast startup:
- ``create_app()`` validates the default flow configuration at startup.
- If ``FlowValidationError`` is raised, the service fails immediately.

Spec §8.3 — Error responses:
- 400 ``invalid_archive`` — upload is empty or over the size budget
- 404 ``scan_not_found`` — scan_id not found
- 500 ``internal`` — unexpected internal error

A scan's flow problems are not request errors: the scan is accepted (202) and
the failure is reported through the result (``status="failed"``, ``error``).
The ``FlowValidationError`` handler below only covers synchronous validation
performable before the scan starts.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from security_skill_scan.api.registry import DEFAULT_TTL_SECONDS, ScanRegistry
from security_skill_scan.api.routes import build_endpoint_specs, router
from security_skill_scan.core.errors import FlowValidationError, SkillNotFoundError
from security_skill_scan.core.flow import FlowLoader
from security_skill_scan.core.orchestrator import _create_default_registry
from security_skill_scan.core.stages import StageRegistry
from security_skill_scan.paths import CONFIG_DIR

logger = logging.getLogger(__name__)

# ─── Package paths ──────────────────────────────────────────────────────────

_DEFAULT_FLOW_PATH = CONFIG_DIR / "flow" / "default_flow.yaml"
"""Default flow YAML bundled with the project."""


def _create_default_stage_registry() -> StageRegistry:
    """Build and return a StageRegistry with all default stages.

    Returns:
        A populated ``StageRegistry`` instance.
    """
    return _create_default_registry()


async def _ttl_sweeper(registry: ScanRegistry, ttl_seconds: float) -> None:
    """Periodically drop expired scan results.

    Args:
        registry: The registry to purge.
        ttl_seconds: Retention window configured on the registry.
    """
    interval = max(1.0, min(ttl_seconds, 60.0))
    while True:
        await asyncio.sleep(interval)
        try:
            await registry.purge_expired()
        except Exception:
            logger.exception("scan registry TTL sweep failed")


# ─── App factory ────────────────────────────────────────────────────────────


def create_app(
    default_flow_path: Path | None = None,
    stage_registry: StageRegistry | None = None,
    max_concurrent_scans: int = 4,
    scan_registry_ttl_seconds: float | None = DEFAULT_TTL_SECONDS,
    stage_timeout_seconds: float | None = 900.0,
) -> FastAPI:
    """Create a configured FastAPI application.

    Validates the default flow configuration at startup.  If the flow
    is invalid, the function raises ``FlowValidationError`` (fail-fast).

    Args:
        default_flow_path: Path to the flow directory (or to any flow YAML
            inside it).  That directory must contain ``default_flow.yaml``
            and ``package_flow.yaml``; one path configures both endpoints.
            Defaults to the bundled flow directory.
        stage_registry: A ``StageRegistry`` instance.  Defaults to a
            registry with all 10 default stages.
        max_concurrent_scans: Maximum scans running at once in this process.
        scan_registry_ttl_seconds: Retention window for finished scan
            results.  Defaults to one hour; ``None`` keeps them for the life
            of the process.
        stage_timeout_seconds: How long a single stage may run before it is
            abandoned (default 900s).  ``None`` disables the budget.

    Returns:
        A fully configured ``FastAPI`` instance.

    Raises:
        FlowValidationError: If the default flow configuration is
            invalid (fail-fast — service won't start).
        ValueError: If ``scan_registry_ttl_seconds`` or
            ``stage_timeout_seconds`` is not positive, the configured flow
            path does not exist, or a flow file is missing from it.
    """
    if stage_timeout_seconds is not None and stage_timeout_seconds <= 0:
        raise ValueError("stage_timeout_seconds must be positive or None")
    if default_flow_path is None:
        flow_dir = _DEFAULT_FLOW_PATH.parent
    else:
        given = Path(default_flow_path)
        if not given.exists():
            raise ValueError(f"flow path not found: {given}")
        flow_dir = given if given.is_dir() else given.parent

    registry = stage_registry or _create_default_stage_registry()
    endpoints = build_endpoint_specs(flow_dir)

    # ── Fail-fast: validate both flows at startup ───────────────────────
    loader = None
    for spec in endpoints.values():
        if not spec.default_flow.is_file():
            raise ValueError(f"flow file not found: {spec.default_flow}")
        spec_loader = FlowLoader(spec.default_flow, registry)  # type: ignore[arg-type]
        try:
            spec_loader.load(None)
        except FlowValidationError as exc:
            logger.error(
                "FATAL: flow validation failed for %s: %s", spec.default_flow, exc
            )
            raise FlowValidationError(f"{spec.default_flow}: {exc}") from exc
        if loader is None:
            loader = spec_loader

    # ── Lifespan ────────────────────────────────────────────────────────
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        sweeper: asyncio.Task | None = None
        if scan_registry_ttl_seconds is not None:
            sweeper = asyncio.create_task(
                _ttl_sweeper(app.state.scan_registry, scan_registry_ttl_seconds)
            )
        try:
            yield
        finally:
            if sweeper is not None:
                sweeper.cancel()
                with suppress(asyncio.CancelledError):
                    await sweeper

    # ── Create app ──────────────────────────────────────────────────────
    app = FastAPI(
        title="Security Skill Scan API",
        version="0.1.0",
        description="REST API for scanning agent skill directories",
        lifespan=lifespan,
    )

    # Store shared state
    app.state.flow_loader = loader
    app.state.endpoints = endpoints
    app.state.stage_timeout_seconds = stage_timeout_seconds
    app.state.scan_registry = ScanRegistry(scan_registry_ttl_seconds)
    app.state.stage_registry = registry
    app.state.scan_semaphore = asyncio.Semaphore(max(1, max_concurrent_scans))
    # Admission gate for scans that already own a work directory.  Releasing
    # this only when the scan finishes keeps queued uploads bounded instead of
    # letting them accumulate on disk while they wait for the scan semaphore.
    app.state.pending_semaphore = asyncio.Semaphore(max(1, max_concurrent_scans))
    # Separate gate for saving/extracting uploads: a queued upload must not
    # wait behind long-running scans, but the number of concurrent extractions
    # (each up to 100 MB) still has to be bounded.
    app.state.upload_semaphore = asyncio.Semaphore(max(1, max_concurrent_scans))

    # Register routes
    app.include_router(router)

    # ── Exception handlers ──────────────────────────────────────────────

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        request: Request, exc: HTTPException
    ) -> JSONResponse:
        """Handle HTTP exceptions with structured error bodies.

        Preserves the existing ``detail`` dict (if any) or wraps
        the status detail as ``{"error": "<message>"}``.
        """
        content = exc.detail if isinstance(exc.detail, dict) else {"error": str(exc.detail)}
        return JSONResponse(
            status_code=exc.status_code,
            content=content,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Handle Pydantic validation errors with a 422 response."""
        return JSONResponse(
            status_code=422,
            content={
                "error": "validation_error",
                "details": str(exc.errors()),
            },
        )

    @app.exception_handler(FlowValidationError)
    async def flow_validation_handler(
        request: Request, exc: FlowValidationError
    ) -> JSONResponse:
        """Handle flow validation errors with a 422 response.

        Kept as a safety net: scans started through the API run in the
        background and report flow errors through ``status="failed"``.
        """
        return JSONResponse(
            status_code=422,
            content={
                "error": "flow_validation",
                "details": str(exc),
            },
        )

    @app.exception_handler(SkillNotFoundError)
    async def skill_not_found_handler(
        request: Request, exc: SkillNotFoundError
    ) -> JSONResponse:
        """Handle skill directory not found with a 404 response."""
        return JSONResponse(
            status_code=404,
            content={
                "error": "skill_not_found",
                "skill_dir": str(getattr(exc, "filename", None) or (exc.args[0] if exc.args else "")),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """Handle unexpected exceptions with a 500 response and trace ID."""
        trace_id = str(uuid.uuid4())
        logger.error(
            "ERROR [trace_id=%s]: %s: %s",
            trace_id,
            type(exc).__name__,
            exc,
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal",
                "trace_id": trace_id,
            },
        )

    return app
