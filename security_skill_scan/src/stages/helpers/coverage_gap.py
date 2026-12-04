"""Prompt-budget fitting helpers.

The module keeps its historical name because ``fit_parts_to_budget`` is
imported from here.  Coverage-gap findings were removed; truncation is now
reported through warnings/audit only.
"""

from __future__ import annotations

from collections.abc import Sequence


# ─── Prompt-budget fitting ──────────────────────────────────────────────────

_MARKER_RESERVE = 512
"""Chars reserved for the truncation marker while fitting parts to a budget."""

_MARKER_PREFIX = "[CONTENT TRUNCATED]"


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

    # Only reserve room for the truncation marker when something is actually
    # dropped: when every part fits, no marker is rendered and the parts may
    # use the full budget.
    keep = _select(budget_chars)
    if not all(keep):
        keep = _select(max(0, budget_chars - _MARKER_RESERVE))

    # A single part larger than the whole budget used to make ``keep`` all
    # false, so the rendered prompt was just a marker (or, with budget 0, an
    # empty string).  The caller then sent an empty prompt and lost all
    # coverage.  Keep a truncated prefix of the first part instead: partial
    # evidence is still evidence, and the omitted labels make the loss
    # explicit.
    if parts and not any(keep):
        first_label, first_text = parts[0]
        omitted = [f"{first_label} (partial)"]
        omitted.extend(label for label, _ in parts[1:])
        marker = _truncation_marker(marker_prefix, omitted)
        body_budget = max(0, budget_chars - len(marker) - 2)
        body = first_text[:body_budget]
        rendered = f"{body}\n\n{marker}" if marker else body
        if len(rendered) > budget_chars:
            rendered = rendered[:budget_chars]
        return rendered, omitted

    def _render() -> tuple[str, list[str]]:
        omitted = [label for (label, _), k in zip(parts, keep) if not k]
        body = "\n\n".join(text for (_label, text), k in zip(parts, keep) if k)
        if not omitted:
            return body, omitted
        marker = _truncation_marker(marker_prefix, omitted)
        return f"{body}\n\n{marker}", omitted

    rendered, omitted = _render()
    # The marker itself can exceed the reserve — drop trailing parts until
    # the whole block fits.
    while len(rendered) > budget_chars and any(keep):
        for idx in range(len(keep) - 1, -1, -1):
            if keep[idx]:
                keep[idx] = False
                break
        rendered, omitted = _render()
    if len(rendered) > budget_chars:
        rendered = rendered[:budget_chars]
    return rendered, omitted


__all__ = ["fit_parts_to_budget"]
