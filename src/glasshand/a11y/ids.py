"""Element ids ``e<n>`` for AT-SPI objects (DESIGN.md §2, §3.3, §3.5).

An AT-SPI object is identified by an ``ObjectRef`` (unique bus name, object path). ``ElementIds``
hands out ``e1``, ``e2``, ... in the spirit of the ``w`` ids of ``x11.windows``: the same object
keeps its id for as long as it is remembered, and an id is never reused for a different object
within the bridge's lifetime (the counter only grows).

Lifecycle. Every view or tree read of a window calls ``begin_generation(window_xid)`` and then
``see(window_xid, ref)`` for each object it prints. An id stays valid while its object keeps
appearing: it is dropped (and resolves to ``STALE_ID``) when

- the caller reports the object gone with ``forget(ref)``,
- the object was not seen in ``MISSED_GENERATIONS`` (2) consecutive generations of its window
  (one miss is tolerated because a paged or subtree view does not show every object), or
- the live-id cap is hit and it is among the least recently seen entries.

Ids are scoped to the window they were last seen in: ``resolve(eid, window_xid)`` raises
``STALE_ID`` for an id of another window, so a stale id can never act on a different window.

Not thread-safe: it is meant to be used from the single event-loop thread only.
"""

import re
from collections import OrderedDict
from dataclasses import dataclass

from glasshand.errors import ErrorCode, GlasshandError

type ObjectRef = tuple[str, str]
"""``(unique bus name, object path)`` of an AT-SPI object."""

MISSED_GENERATIONS = 2
"""Consecutive generations of its window an object may be absent from before its id is stale."""

DEFAULT_MAX_LIVE = 20_000
"""Default cap on the number of live ids."""

MAX_ID_NUMBER = 9_999_999
"""Largest number an id can carry (``e[1-9][0-9]{0,6}``)."""

_ID_RE = re.compile(r"e([1-9][0-9]{0,6})")


@dataclass(slots=True)
class _Entry:
    ref: ObjectRef
    window: int
    last_seen: int
    """Generation number (of ``window``) in which the object was last seen."""


class ElementIds:
    """Maps AT-SPI objects to stable short ids and back, per window generation."""

    def __init__(self, max_live: int = DEFAULT_MAX_LIVE) -> None:
        if max_live < 1:
            msg = "max_live must be at least 1"
            raise ValueError(msg)
        self._max_live = max_live
        self._next = 1
        # Ordered by recency of sighting (oldest first); eviction pops from the front.
        self._entries: OrderedDict[int, _Entry] = OrderedDict()
        self._by_ref: dict[ObjectRef, int] = {}
        self._by_window: dict[int, set[int]] = {}
        self._generation: dict[int, int] = {}

    def __len__(self) -> int:
        """The number of live ids."""
        return len(self._entries)

    def begin_generation(self, window_xid: int) -> int:
        """Start a new generation for ``window_xid`` and return its number (from 1).

        Ids of that window not seen in the last ``MISSED_GENERATIONS`` generations become stale.
        """
        generation = self._generation.get(window_xid, 0) + 1
        self._generation[window_xid] = generation
        for number in tuple(self._by_window.get(window_xid, ())):
            if self._entries[number].last_seen <= generation - 1 - MISSED_GENERATIONS:
                self._drop(number)
        return generation

    def ensure_generation(self, window_xid: int) -> None:
        """Start the window's first generation if it has none; never ages any id."""
        if window_xid not in self._generation:
            self.begin_generation(window_xid)

    def see(self, window_xid: int, ref: ObjectRef) -> str:
        """Record ``ref`` as seen in the current generation of ``window_xid``; return its id.

        A known object keeps its id (and moves to ``window_xid`` if it was last seen elsewhere).
        Raises ``ValueError`` if no generation was begun for the window.
        """
        generation = self._generation.get(window_xid)
        if generation is None:
            msg = "begin_generation must be called before see"
            raise ValueError(msg)
        number = self._by_ref.get(ref)
        if number is None:
            number = self._issue(window_xid, ref, generation)
        else:
            entry = self._entries[number]
            if entry.window != window_xid:
                self._by_window[entry.window].discard(number)
                entry.window = window_xid
                self._by_window.setdefault(window_xid, set()).add(number)
            entry.last_seen = generation
            self._entries.move_to_end(number)
        return f"e{number}"

    def forget(self, ref: ObjectRef) -> None:
        """Report ``ref`` gone: its id becomes stale. Unknown objects are ignored."""
        number = self._by_ref.get(ref)
        if number is not None:
            self._drop(number)

    def resolve(self, eid: str, window_xid: int | None = None) -> ObjectRef:
        """The object behind ``eid``.

        ``INVALID_ARGS`` if ``eid`` is malformed; ``STALE_ID`` if it is unknown, forgotten,
        expired, evicted, or (when ``window_xid`` is given) belongs to another window.
        """
        match = _ID_RE.fullmatch(eid)
        if match is None:
            raise GlasshandError(ErrorCode.INVALID_ARGS, "element id must look like e12")
        entry = self._entries.get(int(match.group(1)))
        if entry is None or (window_xid is not None and entry.window != window_xid):
            raise GlasshandError(ErrorCode.STALE_ID, f"element {eid} no longer exists")
        return entry.ref

    def _issue(self, window_xid: int, ref: ObjectRef, generation: int) -> int:
        if self._next > MAX_ID_NUMBER:
            raise GlasshandError(ErrorCode.INTERNAL)
        while len(self._entries) >= self._max_live:
            self._drop(next(iter(self._entries)))
        number = self._next
        self._next += 1
        self._entries[number] = _Entry(ref, window_xid, generation)
        self._by_ref[ref] = number
        self._by_window.setdefault(window_xid, set()).add(number)
        return number

    def _drop(self, number: int) -> None:
        entry = self._entries.pop(number)
        del self._by_ref[entry.ref]
        self._by_window[entry.window].discard(number)
