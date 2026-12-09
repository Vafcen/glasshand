"""Rate limits and the runaway brake (DESIGN.md §8).

Each action kind has a token bucket. A request takes ``n`` tokens from its bucket or is refused
with ``RATE_LIMITED``; the retry-after is the time the refill needs to cover the shortfall.
Every refusal is a limit hit. Three hits in a row within ten seconds pause the whole bridge for
ten seconds, which stops a runaway agent loop from spinning on refusals. A successful acquire
resets the run of hits. Time comes from an injected monotonic clock so tests can drive it.
"""

import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from glasshand.errors import ErrorCode, GlasshandError

Clock = Callable[[], float]
"""Returns the current time in seconds; must be monotonic."""

MAX_STEPS_PER_BATCH = 50
"""Upper bound on the steps of one ``act`` batch."""


class LimitKind(StrEnum):
    """The action kinds that have a bucket; the value names the kind in messages."""

    ACT = "act"
    TYPE = "type"
    CLICK = "click"
    SCREENSHOT = "screenshot"
    VIEW = "view"
    LAUNCH = "launch"


@dataclass(frozen=True)
class Limits:
    """Refill rates (tokens per second), bursts (bucket size) and the runaway brake settings.

    The defaults are DESIGN.md §8. ``launch`` is one token every five seconds with a burst of one.
    """

    act_rate: float = 10.0
    act_burst: int = 20
    type_rate: float = 30.0
    type_burst: int = 30
    click_rate: float = 20.0
    click_burst: int = 20
    screenshot_rate: float = 2.0
    screenshot_burst: int = 2
    view_rate: float = 4.0
    view_burst: int = 4
    launch_rate: float = 0.2
    launch_burst: int = 1
    brake_hits: int = 3
    brake_window_s: float = 10.0
    brake_pause_s: float = 10.0


DEFAULT_LIMITS = Limits()


def check_batch_size(steps: int, max_steps: int = MAX_STEPS_PER_BATCH) -> None:
    """Reject a batch that has no steps or more than ``max_steps`` of them."""
    if not 1 <= steps <= max_steps:
        message = f"a batch takes 1 to {max_steps} steps, got {steps}"
        raise GlasshandError(ErrorCode.INVALID_ARGS, message)


@dataclass
class _Bucket:
    rate: float
    burst: int
    tokens: float
    updated: float

    def refill(self, now: float) -> None:
        """Add the tokens earned since the last refill, capped at the burst."""
        self.tokens = min(float(self.burst), self.tokens + (now - self.updated) * self.rate)
        self.updated = now


class RateLimiter:
    """Token buckets for every ``LimitKind`` plus one brake shared by all of them."""

    def __init__(self, limits: Limits = DEFAULT_LIMITS, *, clock: Clock = time.monotonic) -> None:
        self._limits = limits
        self._clock = clock
        now = clock()
        specs: dict[LimitKind, tuple[float, int]] = {
            LimitKind.ACT: (limits.act_rate, limits.act_burst),
            LimitKind.TYPE: (limits.type_rate, limits.type_burst),
            LimitKind.CLICK: (limits.click_rate, limits.click_burst),
            LimitKind.SCREENSHOT: (limits.screenshot_rate, limits.screenshot_burst),
            LimitKind.VIEW: (limits.view_rate, limits.view_burst),
            LimitKind.LAUNCH: (limits.launch_rate, limits.launch_burst),
        }
        self._buckets: dict[LimitKind, _Bucket] = {
            kind: _Bucket(rate=rate, burst=burst, tokens=float(burst), updated=now)
            for kind, (rate, burst) in specs.items()
        }
        self._hits: list[float] = []
        self._paused_until: float | None = None

    def acquire(self, kind: LimitKind, n: int = 1) -> None:
        """Take ``n`` tokens of ``kind`` or raise ``RATE_LIMITED`` with a retry-after.

        A request larger than the bucket's burst can never succeed, so it is refused at once
        with no retry-after. ``n`` is a caller bug when it is below one, so that raises
        ``ValueError``.
        """
        if n < 1:
            msg = "a rate-limit request must take at least one token"
            raise ValueError(msg)
        now = self._clock()
        if self._paused_until is not None:
            if now < self._paused_until:
                remaining_ms = math.ceil((self._paused_until - now) * 1000)
                raise GlasshandError(
                    ErrorCode.RATE_LIMITED,
                    "bridge paused after repeated rate-limit hits",
                    retry_after_ms=remaining_ms,
                )
            self._paused_until = None

        bucket = self._buckets[kind]
        bucket.refill(now)
        if n > bucket.burst:
            message = (
                f"{kind} request of {n} exceeds the burst of {bucket.burst}; split it into "
                "smaller requests"
            )
            raise self._refuse(now, message, None)
        if bucket.tokens >= n:
            bucket.tokens -= n
            self._hits.clear()
            return
        wait_ms = math.ceil((n - bucket.tokens) * 1000 / bucket.rate)
        raise self._refuse(now, f"{kind} rate limit reached", wait_ms)

    def _refuse(self, now: float, message: str, wait_ms: int | None) -> GlasshandError:
        """Record a limit hit and build the refusal; a brake overrides the retry-after."""
        if self._record_hit(now):
            wait_ms = math.ceil(self._limits.brake_pause_s * 1000)
        return GlasshandError(ErrorCode.RATE_LIMITED, message, retry_after_ms=wait_ms)

    def _record_hit(self, now: float) -> bool:
        """Count a hit inside the brake window; return True when it trips the brake."""
        window = self._limits.brake_window_s
        self._hits = [hit for hit in self._hits if now - hit < window]
        self._hits.append(now)
        if len(self._hits) < self._limits.brake_hits:
            return False
        self._hits.clear()
        self._paused_until = now + self._limits.brake_pause_s
        return True
