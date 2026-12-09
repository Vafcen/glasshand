"""Error codes and one-line error formatting (DESIGN.md §6).

Every error reaches the agent as exactly one line: ``error <CODE>: <message>``, or
``error STEP <i>/<n> <CODE>: <message>`` inside an ``act`` batch. Messages can carry text
read from the screen, so they are sanitised to a single bounded printable line before they
are stored; no screen text can start a new line or forge a second error.
"""

from enum import StrEnum

MAX_MESSAGE_CHARS = 200
"""Upper bound on the stored message length, ellipsis included."""

INTERNAL_MESSAGE = "internal error; details are in the local log"
"""The only message an INTERNAL error ever carries. Exception details never reach the agent."""

_EMPTY_MESSAGE = "no details"
_ELLIPSIS = "..."


class ErrorCode(StrEnum):
    """Stable error codes; the value is the exact wire spelling."""

    STOPPED = "STOPPED"
    USER_ACTIVE = "USER_ACTIVE"
    SCREEN_LOCKED = "SCREEN_LOCKED"
    APP_NOT_ALLOWED = "APP_NOT_ALLOWED"
    PASSWORD_FIELD = "PASSWORD_FIELD"  # noqa: S105 - an error code, not a password
    FORBIDDEN_KEY = "FORBIDDEN_KEY"
    FOCUS_CHANGED = "FOCUS_CHANGED"
    STALE_ID = "STALE_ID"
    OFF_SCREEN = "OFF_SCREEN"
    UNMAPPABLE_CHAR = "UNMAPPABLE_CHAR"
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    A11Y_UNAVAILABLE = "A11Y_UNAVAILABLE"
    INVALID_ARGS = "INVALID_ARGS"
    INTERNAL = "INTERNAL"


def sanitize_message(text: str) -> str:
    """Reduce ``text`` to one printable line of at most ``MAX_MESSAGE_CHARS`` characters.

    Every non-printable character (controls, line and paragraph separators, format and
    unassigned code points, lone surrogates) becomes a space; runs of whitespace collapse to
    one space; the result is trimmed. Empty input yields a fixed placeholder.
    """
    printable = "".join(ch if ch.isprintable() else " " for ch in text)
    collapsed = " ".join(printable.split())
    if not collapsed:
        return _EMPTY_MESSAGE
    if len(collapsed) > MAX_MESSAGE_CHARS:
        return collapsed[: MAX_MESSAGE_CHARS - len(_ELLIPSIS)] + _ELLIPSIS
    return collapsed


class GlasshandError(Exception):
    """An error the agent receives as one line; ``code`` selects the wire code.

    ``retry_after_ms`` is only meaningful for ``RATE_LIMITED``. For ``INTERNAL`` the message is
    replaced by ``INTERNAL_MESSAGE`` whatever is passed in, so exception text cannot leak.
    """

    def __init__(
        self,
        code: ErrorCode,
        message: str = "",
        *,
        retry_after_ms: int | None = None,
    ) -> None:
        if retry_after_ms is not None:
            if code is not ErrorCode.RATE_LIMITED:
                msg = "retry_after_ms is only valid for RATE_LIMITED"
                raise ValueError(msg)
            if retry_after_ms < 0:
                msg = "retry_after_ms must not be negative"
                raise ValueError(msg)
        self.code = code
        self.message = INTERNAL_MESSAGE if code is ErrorCode.INTERNAL else sanitize_message(message)
        self.retry_after_ms = retry_after_ms
        super().__init__(self.message)


def format_error(error: GlasshandError, *, step: tuple[int, int] | None = None) -> str:
    """Render ``error`` as its single wire line.

    ``step`` is ``(index, total)`` with a 1-based index, used inside an ``act`` batch.
    ``RATE_LIMITED`` with a retry-after appends ``(retry after <N> ms)``.
    """
    if step is None:
        head = f"error {error.code}"
    else:
        index, total = step
        if not 1 <= index <= total:
            msg = "step index must satisfy 1 <= index <= total"
            raise ValueError(msg)
        head = f"error STEP {index}/{total} {error.code}"
    line = f"{head}: {error.message}"
    if error.retry_after_ms is not None:
        line += f" (retry after {error.retry_after_ms} ms)"
    return line
