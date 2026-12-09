"""Unit tests for element ids (``a11y.ids``)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from glasshand.a11y import ids as ids_module
from glasshand.a11y.ids import MISSED_GENERATIONS, ElementIds, ObjectRef
from glasshand.errors import ErrorCode, GlasshandError

WIN_A = 0x400001
WIN_B = 0x400002


def ref(n: int) -> ObjectRef:
    return (":1.7", f"/org/a11y/atspi/accessible/{n}")


def code_of(call: pytest.ExceptionInfo[GlasshandError]) -> ErrorCode:
    return call.value.code


def test_same_object_keeps_its_id_across_generations() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    first = ids.see(WIN_A, ref(1))
    ids.begin_generation(WIN_A)
    assert ids.see(WIN_A, ref(1)) == first
    assert ids.resolve(first, WIN_A) == ref(1)


def test_ids_are_sequential_and_distinct() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    assert [ids.see(WIN_A, ref(n)) for n in range(3)] == ["e1", "e2", "e3"]
    assert len(ids) == 3


def test_generation_numbers_are_per_window() -> None:
    ids = ElementIds()
    assert ids.begin_generation(WIN_A) == 1
    assert ids.begin_generation(WIN_A) == 2
    assert ids.begin_generation(WIN_B) == 1


def test_see_requires_a_generation() -> None:
    with pytest.raises(ValueError, match="begin_generation"):
        ElementIds().see(WIN_A, ref(1))


def test_unseen_object_expires_after_missed_generations() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    kept = ids.see(WIN_A, ref(1))
    gone = ids.see(WIN_A, ref(2))
    for _ in range(MISSED_GENERATIONS):
        ids.begin_generation(WIN_A)
        ids.see(WIN_A, ref(1))
        # Still valid while the misses are tolerated.
        if _ < MISSED_GENERATIONS - 1:
            assert ids.resolve(gone, WIN_A) == ref(2)
    ids.begin_generation(WIN_A)
    assert ids.resolve(kept, WIN_A) == ref(1)
    with pytest.raises(GlasshandError) as exc:
        ids.resolve(gone)
    assert code_of(exc) is ErrorCode.STALE_ID


def test_a_single_miss_is_tolerated() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    eid = ids.see(WIN_A, ref(1))
    ids.begin_generation(WIN_A)  # not seen here
    assert ids.see(WIN_A, ref(1)) == eid
    ids.begin_generation(WIN_A)
    assert ids.resolve(eid) == ref(1)


def test_other_windows_generations_do_not_expire_ids() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    eid = ids.see(WIN_A, ref(1))
    for _ in range(5):
        ids.begin_generation(WIN_B)
    assert ids.resolve(eid, WIN_A) == ref(1)


def test_forget_makes_the_id_stale_and_never_reuses_it() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    eid = ids.see(WIN_A, ref(1))
    ids.forget(ref(1))
    with pytest.raises(GlasshandError) as exc:
        ids.resolve(eid)
    assert code_of(exc) is ErrorCode.STALE_ID
    assert ids.see(WIN_A, ref(1)) != eid  # same path reappearing is a new object
    assert ids.see(WIN_A, ref(2)) == "e3"


def test_forget_unknown_ref_is_a_no_op() -> None:
    ids = ElementIds()
    ids.forget(ref(9))
    assert len(ids) == 0


def test_resolve_is_scoped_to_the_window() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    eid = ids.see(WIN_A, ref(1))
    assert ids.resolve(eid) == ref(1)
    with pytest.raises(GlasshandError) as exc:
        ids.resolve(eid, WIN_B)
    assert code_of(exc) is ErrorCode.STALE_ID


def test_object_seen_in_another_window_moves_there() -> None:
    ids = ElementIds()
    ids.begin_generation(WIN_A)
    eid = ids.see(WIN_A, ref(1))
    ids.begin_generation(WIN_B)
    assert ids.see(WIN_B, ref(1)) == eid
    assert ids.resolve(eid, WIN_B) == ref(1)
    with pytest.raises(GlasshandError):
        ids.resolve(eid, WIN_A)
    # The old window's expiry must not touch the moved id.
    for _ in range(MISSED_GENERATIONS + 1):
        ids.begin_generation(WIN_A)
    assert ids.resolve(eid, WIN_B) == ref(1)


@pytest.mark.parametrize(
    "bad",
    ["", "e", "e0", "e01", "E1", "e-1", "e1 ", " e1", "e1\n", "e12345678", "w1", "e1.5", "e\uff11"],
)
def test_malformed_ids_are_invalid_args(bad: str) -> None:
    with pytest.raises(GlasshandError) as exc:
        ElementIds().resolve(bad)
    assert code_of(exc) is ErrorCode.INVALID_ARGS


def test_never_issued_id_is_stale() -> None:
    with pytest.raises(GlasshandError) as exc:
        ElementIds().resolve("e5")
    assert code_of(exc) is ErrorCode.STALE_ID


def test_cap_evicts_least_recently_seen_first_and_never_reuses() -> None:
    ids = ElementIds(max_live=3)
    ids.begin_generation(WIN_A)
    e1, e2, e3 = (ids.see(WIN_A, ref(n)) for n in (1, 2, 3))
    ids.begin_generation(WIN_A)
    ids.see(WIN_A, ref(1))  # refresh the oldest
    e4 = ids.see(WIN_A, ref(4))  # evicts e2
    assert len(ids) == 3
    assert e4 == "e4"
    with pytest.raises(GlasshandError) as exc:
        ids.resolve(e2)
    assert code_of(exc) is ErrorCode.STALE_ID
    assert ids.resolve(e1) == ref(1)
    assert ids.resolve(e3) == ref(3)
    # The evicted object comes back under a fresh id.
    assert ids.see(WIN_A, ref(2)) == "e5"


def test_max_live_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_live"):
        ElementIds(max_live=0)


def test_id_space_exhaustion_is_internal() -> None:
    ids = ElementIds()
    ids._next = ids_module.MAX_ID_NUMBER
    ids.begin_generation(WIN_A)
    assert ids.see(WIN_A, ref(1)) == "e9999999"
    with pytest.raises(GlasshandError) as exc:
        ids.see(WIN_A, ref(2))
    assert code_of(exc) is ErrorCode.INTERNAL


_OPS = st.one_of(
    st.tuples(st.just("begin"), st.sampled_from([WIN_A, WIN_B])),
    st.tuples(st.just("see"), st.sampled_from([WIN_A, WIN_B]), st.integers(0, 7)),
    st.tuples(st.just("forget"), st.integers(0, 7)),
    st.tuples(st.just("resolve"), st.integers(1, 40), st.sampled_from([None, WIN_A, WIN_B])),
)


@settings(max_examples=300, deadline=None)
@given(ops=st.lists(_OPS, max_size=80), cap=st.integers(2, 12))
def test_ids_stay_one_to_one_and_window_scoped(ops: list[tuple[object, ...]], cap: int) -> None:
    ids = ElementIds(max_live=cap)
    began: set[int] = set()
    ref_of: dict[str, ObjectRef] = {}  # every id ever issued -> its object, forever
    window_of: dict[ObjectRef, int] = {}  # where each object was last seen
    for op in ops:
        match op:
            case ("begin", int(window)):
                ids.begin_generation(window)
                began.add(window)
            case ("see", int(window), int(n)) if window in began:
                eid = ids.see(window, ref(n))
                assert ref_of.setdefault(eid, ref(n)) == ref(n)  # never one id, two refs
                window_of[ref(n)] = window
            case ("forget", int(n)):
                ids.forget(ref(n))
            case ("resolve", int(n), window):
                eid = f"e{n}"
                try:
                    found = ids.resolve(eid, window if isinstance(window, int) else None)
                except GlasshandError as err:
                    assert err.code is ErrorCode.STALE_ID
                else:
                    assert ref_of[eid] == found
                    if isinstance(window, int):
                        assert window_of[found] == window  # never across windows
    live = {}
    for n in range(1, 60):
        try:
            live[n] = ids.resolve(f"e{n}")
        except GlasshandError:
            continue
    assert len(set(live.values())) == len(live)  # never one ref under two live ids
    assert len(ids) == len(live) <= cap
