"""Append-only JSONL audit log without secrets (THREAT_MODEL.md §5.7, DESIGN.md §10.5).

One record per tool call and per step. The API is typed on purpose: every field has a
dedicated parameter, so a caller cannot slip free-form data (window titles, field values,
clipboard, environment) into the log. Typed text has no parameter of its own that is stored:
:meth:`AuditLog.record_type` receives the text, computes its length and character classes,
and drops it. No text and no hash of it ever reaches the file.

The file is ``$XDG_STATE_HOME/glasshand/audit.jsonl`` (a relative ``XDG_STATE_HOME`` is
ignored, default ``~/.local/state``). The directory is 0700 and the file 0600. The file is
opened with ``O_NOFOLLOW`` so a planted symlink makes the write fail instead of being followed.
At 10 MB it rotates to ``audit.jsonl.1`` .. ``audit.jsonl.5``; the oldest is discarded.

Failures to write raise :class:`OSError`; the caller decides whether the action may proceed.
"""

import json
import os
import re
import string
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from glasshand.errors import ErrorCode, sanitize_message

MAX_BYTES = 10 * 1024 * 1024
"""Rotate when the active file would exceed this size."""

BACKUPS = 5
"""Number of rotated files kept (``audit.jsonl.1`` .. ``audit.jsonl.5``)."""

MAX_FIELD_CHARS = 64
"""Upper bound on every logged string (WM_CLASS, role, chord names, tool name)."""

MAX_KEYS = 8
"""Upper bound on chord names per record."""

MAX_POINTS = 8
"""Upper bound on coordinate pairs per record."""

_ELLIPSIS = "..."
_ID_RE = re.compile(r"[a-z][0-9]{1,9}")
_INVALID_ID = "invalid"
_RESULT_OK = "OK"


class Level(StrEnum):
    """Record level. ``security`` marks events the user should look at first."""

    INFO = "info"
    SECURITY = "security"


class StepType(StrEnum):
    """Step types of ``act`` (DESIGN.md §3.5)."""

    CLICK = "click"
    TYPE = "type"
    KEY = "key"
    SCROLL = "scroll"
    DRAG = "drag"
    FOCUS = "focus"
    WAIT = "wait"


class SecurityEvent(StrEnum):
    """Events logged with level ``security``."""

    STOP = "stop"
    FORCED_RELEASE = "forced_release"
    TRIPWIRE = "tripwire"
    POLICY_DENIAL = "policy_denial"


@dataclass(frozen=True, slots=True)
class Target:
    """What a call or step acted on. Only identifiers, never window titles or contents."""

    window: str | None = None
    """Window id such as ``w2``."""
    element: str | None = None
    """Element id such as ``e12``."""
    wm_class: str | None = None
    """``WM_CLASS`` of the window (a class name, not a title)."""
    role: str | None = None
    """Accessibility role of the element."""


@dataclass(frozen=True, slots=True)
class Point:
    """A coordinate pair in pixels."""

    x: int
    y: int


def _clean(value: str) -> str:
    """Reduce ``value`` to one printable line of at most ``MAX_FIELD_CHARS`` characters."""
    line = sanitize_message(value)
    if len(line) > MAX_FIELD_CHARS:
        return line[: MAX_FIELD_CHARS - len(_ELLIPSIS)] + _ELLIPSIS
    return line


def _clean_id(value: str) -> str:
    """Accept only id-shaped values (``w2``, ``e12``); anything else becomes ``invalid``."""
    return value if _ID_RE.fullmatch(value) else _INVALID_ID


def char_classes(text: str) -> str:
    """Return the sorted, comma-joined character classes present in ``text``.

    Classes: ``digit``, ``lower``, ``other``, ``punct``, ``space``, ``upper``. Only ASCII
    letters, digits and punctuation get their own class; every other non-space character
    (accented letters, symbols, emoji) is ``other``.
    """
    found: set[str] = set()
    for ch in text:
        if ch in string.ascii_lowercase:
            found.add("lower")
        elif ch in string.ascii_uppercase:
            found.add("upper")
        elif ch in string.digits:
            found.add("digit")
        elif ch.isspace():
            found.add("space")
        elif ch in string.punctuation:
            found.add("punct")
        else:
            found.add("other")
    return ",".join(sorted(found))


def default_path(environ: dict[str, str] | None = None) -> Path:
    """Return the audit file path; a relative or empty ``XDG_STATE_HOME`` is ignored."""
    env = os.environ if environ is None else environ
    base = env.get("XDG_STATE_HOME", "")
    root = Path(base) if base and Path(base).is_absolute() else Path.home() / ".local" / "state"
    return root / "glasshand" / "audit.jsonl"


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AuditLog:
    """Append-only JSONL audit log with rotation. Thread-safe within one process."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        max_bytes: int = MAX_BYTES,
        backups: int = BACKUPS,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if max_bytes < 1 or backups < 1:
            msg = "max_bytes and backups must be positive"
            raise ValueError(msg)
        self._path = path if path is not None else default_path()
        self._max_bytes = max_bytes
        self._backups = backups
        self._clock = clock
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        """The active audit file."""
        return self._path

    def record(  # noqa: PLR0913 - one keyword per allowed field is the point of the typed API
        self,
        tool: str,
        *,
        step: StepType | None = None,
        target: Target | None = None,
        points: Sequence[Point] = (),
        keys: Sequence[str] = (),
        result: ErrorCode | None = None,
        duration_ms: int = 0,
    ) -> None:
        """Log one tool call or step at level ``info``. ``result=None`` means success."""
        self._write(
            self._build(
                Level.INFO,
                tool,
                step=step,
                target=target,
                points=points,
                keys=keys,
                result=result,
                duration_ms=duration_ms,
            )
        )

    def record_type(
        self,
        tool: str,
        text: str,
        *,
        target: Target | None = None,
        result: ErrorCode | None = None,
        duration_ms: int = 0,
    ) -> None:
        """Log a ``type`` step. Only ``len`` and the character classes of ``text`` are kept."""
        extra = {"typed": {"len": len(text), "classes": char_classes(text)}}
        self._write(
            self._build(
                Level.INFO,
                tool,
                step=StepType.TYPE,
                target=target,
                points=(),
                keys=(),
                result=result,
                duration_ms=duration_ms,
                extra=extra,
            )
        )

    def record_security(  # noqa: PLR0913 - one keyword per allowed field
        self,
        event: SecurityEvent,
        tool: str,
        *,
        step: StepType | None = None,
        target: Target | None = None,
        result: ErrorCode | None = None,
        duration_ms: int = 0,
    ) -> None:
        """Log a stop, forced release, tripwire or policy denial at level ``security``."""
        self._write(
            self._build(
                Level.SECURITY,
                tool,
                step=step,
                target=target,
                points=(),
                keys=(),
                result=result,
                duration_ms=duration_ms,
                extra={"event": event.value},
            )
        )

    def _build(  # noqa: PLR0913 - private helper shared by the three public entry points
        self,
        level: Level,
        tool: str,
        *,
        step: StepType | None,
        target: Target | None,
        points: Sequence[Point],
        keys: Sequence[str],
        result: ErrorCode | None,
        duration_ms: int,
        extra: dict[str, Any] | None = None,
    ) -> str:
        stamp = self._clock().astimezone(UTC).isoformat(timespec="milliseconds")
        entry: dict[str, Any] = {
            "ts": stamp.removesuffix("+00:00") + "Z",
            "level": level.value,
            "tool": _clean(tool),
        }
        if step is not None:
            entry["step"] = step.value
        if extra:
            entry.update(extra)
        if target is not None:
            fields = {
                "w": target.window and _clean_id(target.window),
                "e": target.element and _clean_id(target.element),
                "class": target.wm_class and _clean(target.wm_class),
                "role": target.role and _clean(target.role),
            }
            shown = {k: v for k, v in fields.items() if v}
            if shown:
                entry["target"] = shown
        if points:
            entry["at"] = [[int(p.x), int(p.y)] for p in points[:MAX_POINTS]]
        if keys:
            entry["keys"] = [_clean(k) for k in keys[:MAX_KEYS]]
        entry["result"] = _RESULT_OK if result is None else result.value
        entry["ms"] = max(0, int(duration_ms))
        return json.dumps(entry, ensure_ascii=True, separators=(",", ":")) + "\n"

    def _write(self, line: str) -> None:
        data = line.encode("ascii")
        with self._lock:
            self._ensure_dir()
            fd = self._open()
            size = os.fstat(fd).st_size
            if size > 0 and size + len(data) > self._max_bytes:
                os.close(fd)
                self._rotate()
                fd = self._open()
            try:
                os.write(fd, data)
            finally:
                os.close(fd)

    def _ensure_dir(self) -> None:
        directory = self._path.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.stat().st_mode & 0o077:
            directory.chmod(0o700)

    def _open(self) -> int:
        """Open the active file for append; ``O_NOFOLLOW`` makes a symlink an error."""
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self._path, flags, 0o600)
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o600)
        return fd

    def _rotate(self) -> None:
        """Shift ``audit.jsonl`` -> ``.1`` -> ... -> ``.N``; the oldest file is replaced."""
        for index in range(self._backups - 1, 0, -1):
            source = self._numbered(index)
            if source.exists() or source.is_symlink():
                os.replace(source, self._numbered(index + 1))
        os.replace(self._path, self._numbered(1))

    def _numbered(self, index: int) -> Path:
        return self._path.with_name(f"{self._path.name}.{index}")
