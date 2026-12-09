"""REST API layer for security_skill_scan.

Provides a FastAPI application factory with:
- REST endpoints (``/health``, ``/scans``, …)
- SSE real-time audit streaming
- In-memory scan registry
- Pydantic request/response models

Usage::

    from security_skill_scan.api import create_app

    app = create_app()
"""

from security_skill_scan.api.app import create_app

__all__ = [
    "create_app",
]
