"""Pydantic models for REST API request/response serialization.

Spec §8.2 — REST API:
- ``ScanRequest``: POST /scans and POST /package-scans multipart form metadata
- ``ScanResponse``: POST /scans / POST /package-scans / GET /scans/{id} response
- ``ErrorResponse``: structured error responses (§8.3)

Spec §8.3 — Error response table:
- 404: ``{"error": "skill_not_found", "skill_dir": "..."}``
- 404: ``{"error": "scan_not_found", "scan_id": "..."}``
- 500: ``{"error": "internal", "trace_id": "..."}``
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """Multipart form metadata shared by the two scan endpoints.

    The uploaded archive is the ``file`` part and is not represented here.
    The endpoint — not the body — declares the target kind: ``POST /scans``
    scans a *skill*, ``POST /package-scans`` scans a *package*.

    Attributes:
        user_flow: Optional name/path of a YAML flow in the bundled flow directory.
    """

    user_flow: str | None = Field(
        None, description="Optional YAML flow path inside the bundled flow directory"
    )


class ScanResponse(BaseModel):
    """Response returned after successfully initiating a scan.

    Attributes:
        scan_id: UUID string identifying the scan.  Used to poll for
            results via ``GET /scans/{scan_id}``.
        target_kind: ``"skill"`` for ``POST /scans``, ``"package"`` for
            ``POST /package-scans``.  Echoes the endpoint's declaration.
        flow_used: Bundled flow stem — ``"default_flow"`` for a skill,
            ``"package_flow"`` for a package — or the user flow path when
            ``user_flow`` was supplied.
    """

    scan_id: str = Field(
        ..., description="UUID identifying the scan for status polling"
    )
    target_kind: str = Field(
        ...,
        description='Target kind declared by the endpoint: "skill" or "package"',
    )
    flow_used: str = Field(
        ...,
        description='Flow stem: "default_flow" (skill) or "package_flow" (package)',
    )


class ErrorResponse(BaseModel):
    """Structured error response per §8.3.

    Attributes:
        error: Machine-readable error code (e.g. ``skill_not_found``).
        details: Human-readable detail message (optional).
        extra: Additional context key-value pairs (optional).
    """

    error: str = Field(..., description="Machine-readable error code")
    details: str | None = Field(
        None, description="Human-readable detail message"
    )

    class Config:
        """Allow arbitrary extra fields for context (e.g. skill_dir, scan_id)."""

        extra = "allow"
