import pytest
from hypothesis import given
from hypothesis import strategies as st

from glasshand.errors import (
    INTERNAL_MESSAGE,
    MAX_MESSAGE_CHARS,
    ErrorCode,
    GlasshandError,
    format_error,
    sanitize_message,
)

DESIGN_CODES = [
    "STOPPED",
    "USER_ACTIVE",
    "SCREEN_LOCKED",
    "APP_NOT_ALLOWED",
    "PASSWORD_FIELD",
    "FORBIDDEN_KEY",
    "FOCUS_CHANGED",
    "STALE_ID",
    "OFF_SCREEN",
    "UNMAPPABLE_CHAR",
    "RATE_LIMITED",
    "TIMEOUT",
    "A11Y_UNAVAILABLE",
    "INVALID_ARGS",
    "INTERNAL",
]


def test_codes_match_design_section_6_exactly() -> None:
    assert [code.value for code in ErrorCode] == DESIGN_CODES


def test_code_names_match_values() -> None:
    assert all(code.name == code.value for code in ErrorCode)


def test_format_without_step() -> None:
    error = GlasshandError(ErrorCode.STALE_ID, "e41 no longer exists")
    assert format_error(error) == "error STALE_ID: e41 no longer exists"


def test_format_with_step() -> None:
    error = GlasshandError(ErrorCode.PASSWORD_FIELD, "e41 is a password field")
    line = format_error(error, step=(2, 3))
    assert line == "error STEP 2/3 PASSWORD_FIELD: e41 is a password field"


def test_format_step_bounds_are_checked() -> None:
    error = GlasshandError(ErrorCode.TIMEOUT, "slow")
    assert format_error(error, step=(1, 1)) == "error STEP 1/1 TIMEOUT: slow"
    assert format_error(error, step=(3, 3)) == "error STEP 3/3 TIMEOUT: slow"
    with pytest.raises(ValueError, match="step index"):
        format_error(error, step=(0, 3))
    with pytest.raises(ValueError, match="step index"):
        format_error(error, step=(4, 3))
    with pytest.raises(ValueError, match="step index"):
        format_error(error, step=(1, 0))


def test_empty_message_uses_placeholder() -> None:
    assert format_error(GlasshandError(ErrorCode.TIMEOUT)) == "error TIMEOUT: no details"


def test_retry_after_is_included_for_rate_limited() -> None:
    error = GlasshandError(ErrorCode.RATE_LIMITED, "too many actions", retry_after_ms=1500)
    assert error.retry_after_ms == 1500
    assert format_error(error) == "error RATE_LIMITED: too many actions (retry after 1500 ms)"


def test_retry_after_is_included_inside_a_batch() -> None:
    error = GlasshandError(ErrorCode.RATE_LIMITED, "slow down", retry_after_ms=0)
    assert format_error(error, step=(1, 2)) == (
        "error STEP 1/2 RATE_LIMITED: slow down (retry after 0 ms)"
    )


def test_rate_limited_without_retry_after_omits_it() -> None:
    error = GlasshandError(ErrorCode.RATE_LIMITED, "slow down")
    assert error.retry_after_ms is None
    assert format_error(error) == "error RATE_LIMITED: slow down"


def test_retry_after_is_rejected_for_other_codes() -> None:
    with pytest.raises(ValueError, match="only valid for RATE_LIMITED"):
        GlasshandError(ErrorCode.TIMEOUT, "slow", retry_after_ms=10)


def test_negative_retry_after_is_rejected() -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        GlasshandError(ErrorCode.RATE_LIMITED, "slow down", retry_after_ms=-1)


def test_sanitise_replaces_newlines_and_control_characters() -> None:
    dirty = "line one\nline two\r\nTAB\there\x00nul\x1b[31mred\x7f"
    assert sanitize_message(dirty) == "line one line two TAB here nul [31mred"


def test_sanitise_replaces_unicode_line_separators_and_format_characters() -> None:
    # U+2028/U+2029 split lines in many tools; U+202E is a bidi override used to spoof text.
    dirty = "a\u2028b\u2029c\x85d\u202ee\u00a0f"
    assert sanitize_message(dirty) == "a b c d e f"


def test_sanitise_collapses_whitespace_and_trims() -> None:
    assert sanitize_message("   spaced   \n\n  out   ") == "spaced out"


def test_sanitise_of_only_control_characters_is_placeholder() -> None:
    assert sanitize_message("\n\r\t\x00") == "no details"


def test_sanitise_keeps_short_message_unchanged() -> None:
    assert sanitize_message("e41 is a password field") == "e41 is a password field"


def test_sanitise_truncates_long_message_to_bound() -> None:
    result = sanitize_message("x" * 1000)
    assert len(result) == MAX_MESSAGE_CHARS
    assert result == "x" * (MAX_MESSAGE_CHARS - 3) + "..."


def test_sanitise_at_exact_bound_is_not_truncated() -> None:
    text = "y" * MAX_MESSAGE_CHARS
    assert sanitize_message(text) == text


def test_truncation_happens_after_collapsing() -> None:
    # 300 newlines plus one word: collapsed to a short line, so nothing is truncated.
    assert sanitize_message("\n" * 300 + "word") == "word"


def test_message_is_sanitised_on_construction() -> None:
    error = GlasshandError(ErrorCode.INVALID_ARGS, "bad\nargs\x00")
    assert error.message == "bad args"
    assert str(error) == "bad args"


def test_internal_message_is_fixed_and_hides_details() -> None:
    error = GlasshandError(ErrorCode.INTERNAL, "KeyError: 'secret'\nTraceback (most recent")
    assert error.message == INTERNAL_MESSAGE
    line = format_error(error)
    assert line == f"error INTERNAL: {INTERNAL_MESSAGE}"
    assert "secret" not in line
    assert "Traceback" not in line


def test_internal_message_hides_exception_chain() -> None:
    try:
        try:
            msg = "db password is hunter2"
            raise RuntimeError(msg)
        except RuntimeError as exc:
            raise GlasshandError(ErrorCode.INTERNAL, str(exc)) from exc
    except GlasshandError as caught:
        assert "hunter2" not in format_error(caught, step=(1, 1))
        assert format_error(caught, step=(1, 1)) == (f"error STEP 1/1 INTERNAL: {INTERNAL_MESSAGE}")


def test_error_is_an_exception_carrying_its_code() -> None:
    error = GlasshandError(ErrorCode.STOPPED, "stop file present")
    assert isinstance(error, Exception)
    assert error.code is ErrorCode.STOPPED


@given(
    code=st.sampled_from(list(ErrorCode)),
    message=st.text(),
    retry_after_ms=st.one_of(st.none(), st.integers(min_value=0)),
    step=st.one_of(
        st.none(),
        st.integers(min_value=1, max_value=50).flatmap(
            lambda total: st.tuples(st.integers(min_value=1, max_value=total), st.just(total))
        ),
    ),
)
def test_formatted_error_is_always_one_printable_line(
    code: ErrorCode,
    message: str,
    retry_after_ms: int | None,
    step: tuple[int, int] | None,
) -> None:
    if retry_after_ms is not None and code is not ErrorCode.RATE_LIMITED:
        retry_after_ms = None
    error = GlasshandError(code, message, retry_after_ms=retry_after_ms)
    line = format_error(error, step=step)
    assert len(line.splitlines()) == 1
    assert line.isprintable()
    assert len(error.message) <= MAX_MESSAGE_CHARS
