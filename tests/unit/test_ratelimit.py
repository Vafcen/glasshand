from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.ratelimit import (
    DEFAULT_LIMITS,
    MAX_STEPS_PER_BATCH,
    LimitKind,
    Limits,
    RateLimiter,
    check_batch_size,
)


class FakeClock:
    """A monotonic clock the test moves by hand."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _limiter(limits: Limits = DEFAULT_LIMITS) -> tuple[RateLimiter, FakeClock]:
    clock = FakeClock()
    return RateLimiter(limits, clock=clock), clock


def _rate_limited(limiter: RateLimiter, kind: LimitKind, n: int = 1) -> GlasshandError:
    """Expect ``acquire`` to be refused and return the refusal."""
    with pytest.raises(GlasshandError) as caught:
        limiter.acquire(kind, n)
    assert caught.value.code is ErrorCode.RATE_LIMITED
    return caught.value


def _slow() -> Limits:
    """Limits whose refill is negligible, so brake tests never see a token come back."""
    return replace(DEFAULT_LIMITS, act_rate=1e-9)


def test_default_limits_match_design_section_8() -> None:
    assert DEFAULT_LIMITS.act_rate == 10.0
    assert DEFAULT_LIMITS.act_burst == 20
    assert DEFAULT_LIMITS.type_rate == 30.0
    assert DEFAULT_LIMITS.type_burst == 30
    assert DEFAULT_LIMITS.click_rate == 20.0
    assert DEFAULT_LIMITS.click_burst == 20
    assert DEFAULT_LIMITS.screenshot_rate == 2.0
    assert DEFAULT_LIMITS.screenshot_burst == 2
    assert DEFAULT_LIMITS.view_rate == 4.0
    assert DEFAULT_LIMITS.view_burst == 4
    assert DEFAULT_LIMITS.launch_rate == pytest.approx(0.2)
    assert DEFAULT_LIMITS.launch_burst == 1
    assert DEFAULT_LIMITS.brake_hits == 3
    assert DEFAULT_LIMITS.brake_window_s == 10.0
    assert DEFAULT_LIMITS.brake_pause_s == 10.0


def test_max_steps_per_batch_is_fifty() -> None:
    assert MAX_STEPS_PER_BATCH == 50


@pytest.mark.parametrize(
    ("kind", "burst"),
    [
        (LimitKind.ACT, 20),
        (LimitKind.TYPE, 30),
        (LimitKind.CLICK, 20),
        (LimitKind.SCREENSHOT, 2),
        (LimitKind.VIEW, 4),
        (LimitKind.LAUNCH, 1),
    ],
)
def test_each_default_bucket_starts_full_and_then_refuses(kind: LimitKind, burst: int) -> None:
    limiter, _ = _limiter()
    limiter.acquire(kind, burst)
    _rate_limited(limiter, kind)


def test_buckets_are_independent() -> None:
    limiter, _ = _limiter()
    limiter.acquire(LimitKind.SCREENSHOT, 2)
    limiter.acquire(LimitKind.VIEW, 4)
    limiter.acquire(LimitKind.CLICK, 20)
    limiter.acquire(LimitKind.TYPE, 30)
    limiter.acquire(LimitKind.LAUNCH, 1)
    limiter.acquire(LimitKind.ACT, 20)


def test_act_refills_at_ten_per_second_and_caps_at_burst() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.ACT, 20)
    clock.advance(0.1)
    limiter.acquire(LimitKind.ACT)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(100.0)
    limiter.acquire(LimitKind.ACT, 20)
    _rate_limited(limiter, LimitKind.ACT)


def test_typed_characters_refill_at_thirty_per_second() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.TYPE, 30)
    clock.advance(1.0)
    limiter.acquire(LimitKind.TYPE, 30)
    _rate_limited(limiter, LimitKind.TYPE)


def test_clicks_refill_at_twenty_per_second() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.CLICK, 20)
    clock.advance(0.5)
    limiter.acquire(LimitKind.CLICK, 10)
    _rate_limited(limiter, LimitKind.CLICK)


def test_screenshots_refill_at_two_per_second() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.SCREENSHOT, 2)
    _rate_limited(limiter, LimitKind.SCREENSHOT)
    clock.advance(0.5)
    limiter.acquire(LimitKind.SCREENSHOT)
    _rate_limited(limiter, LimitKind.SCREENSHOT)


def test_views_refill_at_four_per_second() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.VIEW, 4)
    clock.advance(0.25)
    limiter.acquire(LimitKind.VIEW)
    _rate_limited(limiter, LimitKind.VIEW)


def test_launch_allows_one_per_five_seconds() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.LAUNCH)
    clock.advance(4.9)
    _rate_limited(limiter, LimitKind.LAUNCH)
    clock.advance(0.1)
    limiter.acquire(LimitKind.LAUNCH)
    _rate_limited(limiter, LimitKind.LAUNCH)


def test_retry_after_is_the_time_the_refill_needs() -> None:
    limiter, _ = _limiter()
    limiter.acquire(LimitKind.ACT, 20)
    # One token at 10/s is 100 ms; three tokens is 300 ms.
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms == 100
    assert _rate_limited(limiter, LimitKind.ACT, 3).retry_after_ms == 300


def test_retry_after_on_launch_is_five_seconds() -> None:
    limiter, _ = _limiter()
    limiter.acquire(LimitKind.LAUNCH)
    assert _rate_limited(limiter, LimitKind.LAUNCH).retry_after_ms == 5000


def test_waiting_the_retry_after_is_enough() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.ACT, 20)
    error = _rate_limited(limiter, LimitKind.ACT, 3)
    assert error.retry_after_ms is not None
    clock.advance(error.retry_after_ms / 1000)
    limiter.acquire(LimitKind.ACT, 3)


def test_retry_after_uses_the_partial_refill() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.ACT, 20)
    clock.advance(0.5)  # five tokens back
    assert _rate_limited(limiter, LimitKind.ACT, 8).retry_after_ms == 300


def test_oversize_request_is_refused_at_once_without_retry_after() -> None:
    limiter, _ = _limiter()
    error = _rate_limited(limiter, LimitKind.TYPE, 31)
    assert error.retry_after_ms is None
    assert "exceeds the burst of 30" in error.message


def test_oversize_request_consumes_nothing() -> None:
    limiter, _ = _limiter()
    _rate_limited(limiter, LimitKind.ACT, 21)
    limiter.acquire(LimitKind.ACT, 20)


def test_acquire_below_one_token_is_a_programming_error() -> None:
    limiter, _ = _limiter()
    with pytest.raises(ValueError, match="at least one token"):
        limiter.acquire(LimitKind.ACT, 0)


def test_default_clock_is_the_monotonic_clock() -> None:
    limiter = RateLimiter()
    limiter.acquire(LimitKind.VIEW)


def test_three_consecutive_hits_trip_the_brake() -> None:
    limiter, clock = _limiter(_slow())
    limiter.acquire(LimitKind.ACT, 20)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(0.5)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(0.5)
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms == 10_000


def test_paused_bridge_refuses_every_kind_with_the_remaining_pause() -> None:
    limiter, clock = _limiter(_slow())
    limiter.acquire(LimitKind.ACT, 20)
    for _ in range(3):
        _rate_limited(limiter, LimitKind.ACT)
    clock.advance(5.0)
    assert _rate_limited(limiter, LimitKind.CLICK).retry_after_ms == 5000
    assert _rate_limited(limiter, LimitKind.VIEW).retry_after_ms == 5000


def test_brake_expires_after_the_pause() -> None:
    limiter, clock = _limiter(_slow())
    limiter.acquire(LimitKind.ACT, 20)
    for _ in range(3):
        _rate_limited(limiter, LimitKind.ACT)
    clock.advance(9.5)
    _rate_limited(limiter, LimitKind.CLICK)
    clock.advance(0.5)  # exactly at the end of the pause: it is over
    limiter.acquire(LimitKind.CLICK)


def test_refusals_during_the_pause_do_not_count_as_hits() -> None:
    limiter, clock = _limiter(_slow())
    limiter.acquire(LimitKind.ACT, 20)
    for _ in range(3):
        _rate_limited(limiter, LimitKind.ACT)
    clock.advance(5.0)
    for _ in range(5):
        _rate_limited(limiter, LimitKind.ACT)
    clock.advance(5.0)
    # The pause is over and nothing was counted during it: two hits do not brake, the third does.
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms != 10_000
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms != 10_000
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms == 10_000


def test_hits_spread_beyond_the_window_do_not_trip_the_brake() -> None:
    limiter, clock = _limiter(_slow())
    limiter.acquire(LimitKind.ACT, 20)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(5.0)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(5.0)
    # The first hit is exactly ten seconds old, so it has left the window: this is hit two.
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms != 10_000
    # The next hit is the third inside the window and trips the brake.
    assert _rate_limited(limiter, LimitKind.ACT).retry_after_ms == 10_000


def test_success_resets_the_consecutive_count() -> None:
    limiter, clock = _limiter()
    limiter.acquire(LimitKind.ACT, 20)
    _rate_limited(limiter, LimitKind.ACT)
    _rate_limited(limiter, LimitKind.ACT)
    clock.advance(1.0)  # ten tokens back
    limiter.acquire(LimitKind.ACT)  # success resets the run of hits
    assert _rate_limited(limiter, LimitKind.ACT, 20).retry_after_ms == 1100
    assert _rate_limited(limiter, LimitKind.ACT, 20).retry_after_ms == 1100
    assert _rate_limited(limiter, LimitKind.ACT, 20).retry_after_ms == 10_000


def test_brake_hits_are_counted_across_kinds() -> None:
    limiter, _ = _limiter()
    limiter.acquire(LimitKind.LAUNCH)
    limiter.acquire(LimitKind.SCREENSHOT, 2)
    _rate_limited(limiter, LimitKind.LAUNCH)
    _rate_limited(limiter, LimitKind.SCREENSHOT, 3)
    assert _rate_limited(limiter, LimitKind.VIEW, 5).retry_after_ms == 10_000


def test_oversize_refusals_count_toward_the_brake() -> None:
    limiter, _ = _limiter()
    _rate_limited(limiter, LimitKind.ACT, 21)
    _rate_limited(limiter, LimitKind.ACT, 21)
    error = _rate_limited(limiter, LimitKind.ACT, 21)
    assert error.retry_after_ms == 10_000


def test_check_batch_size_accepts_one_to_fifty_steps() -> None:
    check_batch_size(1)
    check_batch_size(50)


@pytest.mark.parametrize("steps", [0, -1, 51])
def test_check_batch_size_rejects_out_of_range_as_invalid_args(steps: int) -> None:
    with pytest.raises(GlasshandError) as caught:
        check_batch_size(steps)
    assert caught.value.code is ErrorCode.INVALID_ARGS
    assert caught.value.retry_after_ms is None


def test_check_batch_size_takes_a_custom_maximum() -> None:
    check_batch_size(3, max_steps=3)
    with pytest.raises(GlasshandError, match="1 to 3 steps, got 4"):
        check_batch_size(4, max_steps=3)


_KINDS = list(LimitKind)


@given(
    operations=st.lists(
        st.tuples(
            st.floats(min_value=0.0, max_value=5.0, allow_nan=False, allow_infinity=False),
            st.sampled_from(_KINDS),
            st.integers(min_value=1, max_value=35),
        ),
        max_size=200,
    )
)
def test_tokens_stay_within_zero_and_burst_and_retry_after_is_never_negative(
    operations: list[tuple[float, LimitKind, int]],
) -> None:
    limiter, clock = _limiter()
    for advance, kind, n in operations:
        clock.advance(advance)
        try:
            limiter.acquire(kind, n)
        except GlasshandError as error:
            assert error.code is ErrorCode.RATE_LIMITED
            assert error.retry_after_ms is None or error.retry_after_ms >= 0
        for bucket_kind, bucket in limiter._buckets.items():
            assert 0.0 <= bucket.tokens <= bucket.burst, bucket_kind
