"""Shared orchestration for stages that send budgeted prompts.

Stages supply their prompt values and batch parser; this module owns the
fast-path decision, chunk splitting, map-reduce wiring, truncation warnings,
and LLM-call error handling.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.types import FileChunk, Finding, SkillContext
from security_skill_scan.stages.helpers.batch import split_chunk_for_budget
from security_skill_scan.stages.helpers.map_reduce import map_reduce_chunks
from security_skill_scan.stages.helpers.prompt_budget import (
    MIN_CHUNK_BODY_CHARS,
    PromptBudget,
    PromptStatus,
)
from security_skill_scan.stages.helpers.prompt_chunks import max_chunk_header_length
from security_skill_scan.stages.llm_client import LLMClient

log = get_logger(__name__)

BatchScanner = Callable[..., Awaitable[list[Finding]]]


@dataclass(frozen=True)
class PromptBatchResult:
    """Outcome of one budgeted prompt call."""

    text: str | None
    skipped: bool = False
    total: int = 0
    max_chars: int = 0


def prompt_over_budget_finding(
    stage_name: str,
    batch: Sequence[FileChunk],
    total: int,
    max_chars: int,
) -> Finding:
    """Report a batch that was skipped because its prompt cannot fit."""
    labels = ", ".join(
        f"{chunk.file_path}:{chunk.start_line}-{chunk.end_line}"
        for chunk in batch
    )
    return Finding(
        rule_id=f"coverage_gap.{stage_name}.prompt_over_budget",
        severity="low",
        confidence=1.0,
        evidence=(
            f"prompt size {total} exceeds budget {max_chars}; "
            f"skipped {len(batch)} file block(s): {labels}"
        ),
        risk_point=(
            "Files were not analyzed because the prompt could not fit "
            "the configured budget"
        ),
        refers_to=tuple(
            f"{chunk.file_path}:{chunk.start_line}:{index}"
            for index, chunk in enumerate(batch)
        )
        or (f"{stage_name}:prompt_over_budget",),
        category="coverage-gap",
        stage=stage_name,
    )


async def send_prompt_batch(
    *,
    stage_name: str,
    ctx: SkillContext,
    llm: LLMClient,
    system: str,
    budget: PromptBudget,
    values: Mapping[str, str],
    parts: Sequence[tuple[str, str]],
    log_prefix: str,
    truncate_marker: str,
) -> PromptBatchResult:
    """Render one batch, enforce its budget, and call the model.

    Returns ``None`` when the prompt cannot fit or the LLM call fails; the
    warning and log field are emitted here so stages only parse the response.
    """
    plan = budget.plan(
        values,
        parts=parts,
        minimum=0,
        marker_prefix=truncate_marker,
    )
    if not plan.fits:
        labels = ", ".join(label for label, _text in parts)
        ctx.warnings.append(
            f"{stage_name}: batch prompt size {plan.total} exceeds budget "
            f"{budget.max_chars}; skipped {len(parts)} file block(s): {labels}"
        )
        log.warning(
            f"{log_prefix}_batch_skipped",
            stage=stage_name,
            total=plan.total,
            budget=budget.max_chars,
            blocks=len(parts),
            files=labels,
        )
        return PromptBatchResult(
            text=None,
            skipped=True,
            total=plan.total,
            max_chars=budget.max_chars,
        )

    if plan.status is PromptStatus.TRIMMED:
        ctx.warnings.append(
            f"{stage_name}: batch prompt size {plan.total} exceeds budget "
            f"{budget.max_chars}; {len(plan.omitted)} of {len(parts)} "
            f"file block(s) omitted"
        )
        log.warning(
            f"{log_prefix}_batch_truncated",
            stage=stage_name,
            total=plan.total,
            budget=budget.max_chars,
            omitted=len(plan.omitted),
        )

    try:
        text = await llm.chat(system=system, user=plan.user)
    except Exception as exc:
        ctx.warnings.append(f"{stage_name}: LLM call failed: {exc}")
        log.warning(f"{log_prefix}_llm_failed", stage=stage_name, error=str(exc))
        return PromptBatchResult(text=None)
    return PromptBatchResult(text=text)


async def run_prompt_batches(
    *,
    stage_name: str,
    ctx: SkillContext,
    chunks: Sequence[FileChunk],
    budget: PromptBudget,
    values: Mapping[str, str],
    split_values: Mapping[str, str],
    scan_batch: BatchScanner,
    scan_kwargs: Mapping[str, Any],
    max_concurrency: int,
    log_prefix: str,
    truncate_marker: str,
    inject_signatures: bool = False,
    reduce_fn: Callable[[list[Finding]], list[Finding]] | None = None,
) -> list[Finding]:
    """Run the fast path or shard oversized chunks into map-reduce batches."""
    plan = budget.plan(values)
    if plan.fits:
        return await scan_batch(list(chunks), ctx, **scan_kwargs)

    fixed_chars = budget.length(split_values)
    available = budget.max_chars - fixed_chars
    if available < MIN_CHUNK_BODY_CHARS:
        ctx.warnings.append(
            f"{stage_name}: fixed prompt consumes the whole budget "
            f"(only {available} chars remain, minimum chunk "
            f"{MIN_CHUNK_BODY_CHARS}); cannot shard remaining chunks"
        )
        log.warning(
            f"{log_prefix}_budget_exhausted",
            stage=stage_name,
            total=plan.total,
            budget=budget.max_chars,
        )
        return [
            prompt_over_budget_finding(
                stage_name, [], plan.total, budget.max_chars
            )
        ]

    body_budget = budget.remaining(split_values, minimum=MIN_CHUNK_BODY_CHARS)
    header_reserve = max_chunk_header_length(chunks)
    sharded: list[FileChunk] = []
    for chunk in chunks:
        sharded.extend(
            split_chunk_for_budget(
                chunk, body_budget, header_reserve=header_reserve
            )
        )

    ctx.warnings.append(
        f"{stage_name}: prompt size {plan.total} exceeds budget {budget.max_chars}; "
        f"sharding into map-reduce batches "
        f"({len(sharded)} chunk(s) from {len(chunks)})"
    )
    log.warning(
        f"{log_prefix}_sharded",
        stage=stage_name,
        total=plan.total,
        budget=budget.max_chars,
        chunks=len(chunks),
        sharded_chunks=len(sharded),
    )

    async def _map(
        batch: list[FileChunk], batch_ctx: SkillContext
    ) -> list[Finding]:
        return await scan_batch(batch, batch_ctx, **scan_kwargs)

    return await map_reduce_chunks(
        sharded,
        ctx,
        _map,
        max_concurrency=max_concurrency,
        inject_signatures=inject_signatures,
        max_chars_per_batch=body_budget,
        per_chunk_overhead=header_reserve,
        reduce_fn=reduce_fn,
    )
