"""Measuring helpers for the phase-2 exit benchmarks (tokens of agent-visible text, latency)."""

import math
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

CHARS_PER_TOKEN = 3.5


def approx_tokens(text: str) -> int:
    """Token estimate ``ceil(chars / 3.5)``: stricter than the usual 4 characters per token."""
    return math.ceil(len(text) / CHARS_PER_TOKEN)


def visible_text(result: Mapping[str, Any]) -> str:
    """Every text block of a tool result, newline-joined; image blocks (data) are excluded."""
    return "\n".join(str(b["text"]) for b in result["content"] if b["type"] == "text")


def session_tokens(results: Iterable[Mapping[str, Any]]) -> int:
    """Estimated tokens of all agent-visible text over a session's tool results."""
    return sum(approx_tokens(visible_text(result)) for result in results)


def percentile(values: Sequence[float], fraction: float) -> float:
    """Nearest-rank percentile (``fraction`` in (0, 1]): the smallest value covering it."""
    if not values or not 0 < fraction <= 1:
        raise ValueError("percentile needs values and a fraction in (0, 1]")
    ordered = sorted(values)
    return ordered[math.ceil(fraction * len(ordered)) - 1]
