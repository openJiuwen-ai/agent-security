"""FastAPI application factory for the skill scan REST API.

Spec §11 — fail-fast startup:
- ``create_app()`` validates the default flow configuration at startup.
- If ``FlowValidationError`` is raised, the service fails immediately.

Spec §8.3 — Error responses:
- 400 ``invalid_archive`` — upload is empty, not a ZIP, or unsafe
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
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from security_skill_scan.api.registry import ScanRegistry
from security_skill_scan.api.routes import router
from security_skill_scan.core.errors import FlowValidationError, SkillNotFoundError
from security_skill_scan.core.flow import FlowLoader
from security_skill_scan.core.orchestrator import _create_default_registry
from security_skill_scan.paths import CONFIG_DIR

# ─── Package paths ──────────────────────────────────────────────────────────

_DEFAULT_FLOW_PATH = CONFIG_DIR / "flow" / "default_flow.yaml"
"""Default flow YAML bundled with the project."""

logger = logging.getLogger(__name__)


def _create_default_stage_registry() -> object:
    """Build and return a StageRegistry with all 7 default stages.

    Returns:
        A populated ``StageRegistry`` instance.
    """
    return _create_default_registry()


# ─── App factory ────────────────────────────────────────────────────────────


def create_app(
    default_flow_path: Path | None = None,
    stage_registry: object | None = None,
    max_concurrent_scans: int = 4,
) -> FastAPI:
    """Create a configured FastAPI application.

    Validates the default flow configuration at startup.  If the flow
    is invalid, the function raises ``FlowValidationError`` (fail-fast).

    Args:
        default_flow_path: Path to the default flow YAML.  Defaults to
            the bundled ``configs/default_flow.yaml``.
        stage_registry: A ``StageRegistry`` instance.  Defaults to a
            registry with all 7 default stages.
        max_concurrent_scans: Maximum scans running at once in this process.

    Returns:
        A fully configured ``FastAPI`` instance.

    Raises:
        FlowValidationError: If the default flow configuration is
            invalid (fail-fast — service won't start).
    """
    flow_path = default_flow_path or _DEFAULT_FLOW_PATH
    registry = stage_registry or _create_default_stage_registry()

    # ── Fail-fast: validate default flow at startup ─────────────────────
    loader = FlowLoader(flow_path, registry)  # type: ignore[arg-type]
    try:
        loader.load(None)
    except FlowValidationError as exc:
        logger.error("FATAL: default flow validation failed: %s", exc)
        raise

    # ── Lifespan ────────────────────────────────────────────────────────
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        # Startup: nothing to do (validation already passed in create_app)
        yield

    # ── Create app ──────────────────────────────────────────────────────
    app = FastAPI(
        title="Security Skill Scan API",
        version="0.1.0",
        description="REST API for scanning agent skill directories",
        lifespan=lifespan,
    )

    # Store shared state
    app.state.flow_loader = loader
    app.state.scan_registry = ScanRegistry()
    app.state.scan_semaphore = asyncio.Semaphore(max(1, max_concurrent_scans))
    # Separate gate for saving/extracting uploads: a queued upload must not
    # wait behind long-running scans, but the number of concurrent extractions
    # (each up to 1 GB) still has to be bounded.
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
