"""helpers — reusable stage utilities.

Sub-package providing reusable async helpers that stages can import to avoid
reimplementing concurrency control, error isolation, and signature injection.

Exports:
- :func:`batch_chunks_by_budget` — cross-file chunk batching (Strategy D)
- :func:`map_reduce_chunks` — chunk-level map-reduce with optional signature injection
- :func:`map_reduce_files`  — file-level map-reduce (no chunking)
- :func:`_run_with_concurrency` — semaphore-bounded gather helper
- :func:`load_stage_config` — config loader with env-var expansion
- :func:`clear_cache` — clear the config cache
"""

from security_skill_scan.stages.helpers.batch import batch_chunks_by_budget
from security_skill_scan.stages.helpers.config import clear_cache, load_stage_config
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.helpers.map_reduce import (
    _run_with_concurrency,
    map_reduce_chunks,
    map_reduce_files,
)

__all__ = [
    "_run_with_concurrency",
    "batch_chunks_by_budget",
    "clear_cache",
    "dedup_findings",
    "load_stage_config",
    "map_reduce_chunks",
    "map_reduce_files",
]
