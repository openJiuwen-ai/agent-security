"""Prompt rendering and prompt-budget helpers.

Prompt templates use ``<<<NAME>>>`` placeholders.  Rendering is deliberately
single-pass: values inserted by one substitution are never reconsidered, so
untrusted content (source code, LLM output) cannot expand another placeholder.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

# ─── Rendering ─────────────────────────────────────────────────────────────

DEFAULT_MAX_PROMPT_CHARS = 60_000
"""Default hard cap for one rendered LLM prompt."""

MIN_PROMPT_CHARS = 20_000
"""Smallest prompt budget accepted from flow configuration.

Flow validation rejects smaller values at startup instead of silently
inflating them: a tiny configured budget almost always means the operator
picked the wrong unit or copied a stale value.
"""

MIN_CHUNK_BODY_CHARS = 1_024
"""Smallest useful chunk body after fixed prompt and headers are reserved."""

_MARKER_PREFIX = "[CONTENT TRUNCATED]"


def resolve_prompt_budget(value: int | None) -> int:
    """Return the configured prompt budget, or the default when unset.

    This is the single budget gate for both flow-config loading and direct
    stage calls.  A smaller value is an operator error, not something to
    silently repair: fail instead of running with a budget the stage cannot
    reason about.
    """
    budget = value if value is not None else DEFAULT_MAX_PROMPT_CHARS
    if budget < MIN_PROMPT_CHARS:
        raise ValueError(
            f"prompt budget {budget} is below the "
            f"{MIN_PROMPT_CHARS}-char minimum"
        )
    return budget


def render_prompt(template: str, values: Mapping[str, str]) -> str:
    """Replace ``<<<NAME>>>`` placeholders in *template* in one pass.

    Args:
        template: Prompt template containing zero or more placeholders.
        values: Mapping from the exact placeholder token (for example
            ``"<<<FILES>>>"``) to its replacement.  Unknown placeholders are
            left untouched.

    Returns:
        The rendered prompt.
    """
    if not template or not values:
        return template
    # Longest first so that a short placeholder cannot shadow a longer one
    # with the same prefix (for example <<<FILE>>> vs <<<FILES>>>).
    pattern = re.compile(
        "|".join(re.escape(token) for token in sorted(values, key=len, reverse=True))
    )
    return pattern.sub(lambda match: values[match.group(0)], template)


def rendered_prompt_length(system: str, user: str) -> int:
    """Return the character count sent to the model for a system/user pair."""
    return len(system) + len(user)


class PromptStatus(Enum):
    """Outcome of fitting one prompt into its budget."""

    FITS = "fits"
    TRIMMED = "trimmed"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class PromptPlan:
    """A rendered prompt and the budget decision that produced it."""

    user: str
    values: Mapping[str, str]
    status: PromptStatus
    total: int
    omitted: tuple[str, ...] = ()

    @property
    def fits(self) -> bool:
        return self.status is not PromptStatus.SKIPPED


@dataclass(frozen=True)
class TextFit:
    """Text that either already fits or was truncated to the limit."""

    text: str
    truncated: bool


@dataclass(frozen=True)
class PromptBudget:
    """A prompt plus the character budget it must be rendered within.

    All length arithmetic lives here so stages do not re-implement it.
    """

    system: str
    template: str
    max_chars: int

    def render(self, values: Mapping[str, str] | None = None) -> str:
        """Render the user prompt with *values*."""
        return render_prompt(self.template, values or {})

    def length(self, values: Mapping[str, str] | None = None) -> int:
        """Actual rendered system + user length."""
        return rendered_prompt_length(self.system, self.render(values))

    def fits(self, values: Mapping[str, str] | None = None) -> bool:
        """Whether the rendered prompt fits ``max_chars``."""
        return self.length(values) <= self.max_chars

    def remaining(
        self,
        values: Mapping[str, str] | None = None,
        *,
        reserve: int | None = None,
        minimum: int = 0,
    ) -> int:
        """Characters left for one replaceable block after fixed *values*."""
        reserve_chars = reserve or 0
        return max(minimum, self.max_chars - self.length(values) - reserve_chars)

    def fit_parts(
        self,
        parts: Sequence[tuple[str, str]],
        values: Mapping[str, str] | None = None,
        *,
        reserve: int | None = None,
        minimum: int = 0,
        marker_prefix: str = _MARKER_PREFIX,
    ) -> tuple[str, list[str]]:
        """Fit ``(label, text)`` parts into the remaining prompt budget."""
        return fit_parts_to_budget(
            parts,
            self.remaining(values, reserve=reserve, minimum=minimum),
            marker_prefix=marker_prefix,
        )

    def fit_text(
        self,
        text: str,
        values: Mapping[str, str] | None = None,
        *,
        reserve: int | None = None,
        minimum: int = 0,
    ) -> TextFit:
        """Truncate *text* to the space left after *values*."""
        limit = self.remaining(values, reserve=reserve, minimum=minimum)
        if len(text) <= limit:
            return TextFit(text, False)
        return TextFit(text[:limit], True)

    def plan(
        self,
        values: Mapping[str, str] | None = None,
        *,
        parts: Sequence[tuple[str, str]] | None = None,
        block_key: str = "<<<FILES>>>",
        reserve: int | None = None,
        minimum: int = 0,
        marker_prefix: str = _MARKER_PREFIX,
    ) -> PromptPlan:
        """Render and, when needed, trim *parts* to fit the budget.

        Stages receive a status instead of comparing lengths themselves.
        """
        base = dict(values or {})
        if parts is None:
            total = self.length(base)
            if total <= self.max_chars:
                return PromptPlan(self.render(base), base, PromptStatus.FITS, total)
            return PromptPlan("", base, PromptStatus.SKIPPED, total)

        full_block = "\n\n".join(text for _label, text in parts)
        full_values = {**base, block_key: full_block}
        total = self.length(full_values)
        if total <= self.max_chars:
            return PromptPlan(
                self.render(full_values), full_values, PromptStatus.FITS, total
            )

        # fit_parts_to_budget already reserves room for its omission marker.
        # Passing the budget's default marker reserve here would subtract it
        # twice and drop parts that still fit.
        block, omitted = self.fit_parts(
            parts,
            base,
            reserve=0,
            minimum=minimum,
            marker_prefix=marker_prefix,
        )
        fitted = {**base, block_key: block}
        rendered = self.render(fitted)
        fitted_total = self.length(fitted)
        if parts and not block:
            return PromptPlan(
                "", fitted, PromptStatus.SKIPPED, fitted_total, tuple(omitted)
            )
        status = (
            PromptStatus.TRIMMED
            if fitted_total <= self.max_chars
            else PromptStatus.SKIPPED
        )
        return PromptPlan(rendered, fitted, status, fitted_total, tuple(omitted))


# ─── Prompt-budget fitting ──────────────────────────────────────────────────


def _truncation_marker(prefix: str, omitted: Sequence[str]) -> str:
    """Build the marker naming the omitted parts."""
    listed = ", ".join(omitted)
    return (
        f"{prefix} {len(omitted)} file(s) omitted from this prompt because of "
        f"the prompt-size budget: {listed}"
    )


def fit_parts_to_budget(
    parts: Sequence[tuple[str, str]],
    budget_chars: int,
    *,
    marker_prefix: str = _MARKER_PREFIX,
) -> tuple[str, list[str]]:
    """Join ``(label, text)`` parts so the result fits *budget_chars*.

    Whole parts are kept in their original order.  A part that does not fit
    is dropped **entirely** rather than cut in half: handing an LLM half a
    source file produces a worse verdict than handing it none.  The dropped
    parts are named in an explicit marker so the model knows the view it
    received is partial (and so the gap can be reported upstream).

    Args:
        parts: ``(label, text)`` pairs, in the order they should appear.
        budget_chars: Maximum length of the returned text.  ``<= 0`` returns
            just the marker.
        marker_prefix: Prefix of the truncation marker.

    Returns:
        ``(rendered_text, omitted_labels)``.
    """
    if not parts:
        return "", []

    def _select(limit: int) -> list[bool]:
        selected: list[bool] = []
        used = 0
        for _label, text in parts:
            cost = len(text) + (2 if any(selected) else 0)
            if used + cost > limit:
                selected.append(False)
                continue
            selected.append(True)
            used += cost
        return selected

    keep = _select(budget_chars)

    def _render() -> tuple[str, list[str]]:
        omitted = [label for (label, _), k in zip(parts, keep, strict=True) if not k]
        body = "\n\n".join(text for (_label, text), k in zip(parts, keep, strict=True) if k)
        if not omitted:
            return body, omitted
        marker = _truncation_marker(marker_prefix, omitted)
        return f"{body}\n\n{marker}", omitted

    # Keep the first-pass selection when it contains anything: reserving
    # marker room unconditionally would drop a part that fits, and then the
    # fallback would incorrectly label that full part as "(partial)".
    if any(keep):
        rendered, omitted = _render()
        while len(rendered) > budget_chars and any(keep):
            for idx in range(len(keep) - 1, -1, -1):
                if keep[idx]:
                    keep[idx] = False
                    break
            rendered, omitted = _render()
        if any(keep) and len(rendered) <= budget_chars:
            return rendered, omitted

    # A single part larger than the whole budget used to make ``keep`` all
    # false, so the rendered prompt was just a marker (or, with budget 0, an
    # empty string).  The caller then sent an empty prompt and lost all
    # coverage.  Keep a truncated prefix of the first part instead: partial
    # evidence is still evidence, and the omitted labels make the loss
    # explicit.
    if parts:
        first_label, first_text = parts[0]
        omitted = [f"{first_label} (partial)"]
        omitted.extend(label for label, _ in parts[1:])
        marker = _truncation_marker(marker_prefix, omitted)
        body_budget = max(0, budget_chars - len(marker) - 2)
        if body_budget <= 0:
            return "", omitted
        body = first_text[:body_budget]
        if len(body) >= len(first_text):
            omitted[0] = first_label
            marker = _truncation_marker(marker_prefix, omitted)
            body = first_text[: max(0, budget_chars - len(marker) - 2)]
        rendered = f"{body}\n\n{marker}" if marker else body
        if len(rendered) > budget_chars:
            rendered = rendered[:budget_chars]
        return rendered, omitted
    return "", []


__all__ = [
    "PromptBudget",
    "PromptPlan",
    "PromptStatus",
    "TextFit",
    "fit_parts_to_budget",
    "render_prompt",
    "rendered_prompt_length",
]
