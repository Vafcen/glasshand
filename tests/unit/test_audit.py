import json
import os
import stat
import threading
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from glasshand.errors import ErrorCode
from glasshand.security.audit import (
    MAX_FIELD_CHARS,
    MAX_KEYS,
    MAX_POINTS,
    AuditLog,
    Point,
    SecurityEvent,
    StepType,
    Target,
    char_classes,
    default_path,
)

FIXED = datetime(2026, 12, 9, 10, 30, 15, 123000, tzinfo=UTC)


def fixed_clock() -> datetime:
    return FIXED


def make_log(tmp_path: Path, **kwargs: int) -> AuditLog:
    return AuditLog(tmp_path / "state" / "glasshand" / "audit.jsonl", clock=fixed_clock, **kwargs)


def lines(log: AuditLog) -> list[dict[str, object]]:
    return [json.loads(line) for line in log.path.read_text().splitlines()]


# --- record format -------------------------------------------------------------------------


def test_full_record_format(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record(
        "act",
        step=StepType.CLICK,
        target=Target(window="w2", element="e12", wm_class="Firefox", role="push button"),
        points=[Point(512, 300)],
        keys=["ctrl+s"],
        result=ErrorCode.STALE_ID,
        duration_ms=42,
    )
    assert lines(log) == [
        {
            "ts": "2026-12-09T10:30:15.123Z",
            "level": "info",
            "tool": "act",
            "step": "click",
            "target": {"w": "w2", "e": "e12", "class": "Firefox", "role": "push button"},
            "at": [[512, 300]],
            "keys": ["ctrl+s"],
            "result": "STALE_ID",
            "ms": 42,
        }
    ]


def test_minimal_record_omits_empty_fields(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record("view", target=Target(), duration_ms=-5)
    assert lines(log) == [
        {"ts": "2026-12-09T10:30:15.123Z", "level": "info", "tool": "view", "result": "OK", "ms": 0}
    ]


def test_one_line_per_record_and_append_only(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record("a")
    log.record("b")
    other = make_log(tmp_path)
    other.record("c")
    assert [r["tool"] for r in lines(log)] == ["a", "b", "c"]


def test_timestamp_is_utc_whatever_the_clock_zone(tmp_path: Path) -> None:
    zone = timezone(timedelta(hours=5))
    log = AuditLog(tmp_path / "a.jsonl", clock=lambda: datetime(2026, 1, 1, 5, 0, tzinfo=zone))
    log.record("view")
    assert lines(log)[0]["ts"] == "2026-01-01T00:00:00.000Z"


def test_default_clock_is_recent_utc(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    log.record("view")
    stamp = str(lines(log)[0]["ts"])
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    assert abs(datetime.now(UTC) - parsed) < timedelta(seconds=30)


def test_security_record(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record_security(
        SecurityEvent.POLICY_DENIAL,
        "act",
        step=StepType.KEY,
        target=Target(wm_class="gnome-terminal-server"),
        result=ErrorCode.APP_NOT_ALLOWED,
    )
    record = lines(log)[0]
    assert record["level"] == "security"
    assert record["event"] == "policy_denial"
    assert record["result"] == "APP_NOT_ALLOWED"
    assert record["target"] == {"class": "gnome-terminal-server"}


@pytest.mark.parametrize("event", list(SecurityEvent))
def test_every_security_event_is_logged(tmp_path: Path, event: SecurityEvent) -> None:
    log = make_log(tmp_path)
    log.record_security(event, "stop")
    assert lines(log)[0]["event"] == event.value


# --- sanitising and bounds -------------------------------------------------------------------


def test_strings_are_one_bounded_line(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    evil = "Fire\nfox\x1b[31m\r" + "x" * 500
    log.record(evil, target=Target(wm_class=evil, role=evil), keys=[evil])
    assert len(log.path.read_text().splitlines()) == 1
    record = lines(log)[0]
    target = record["target"]
    assert isinstance(target, dict)
    for value in (record["tool"], target["class"], target["role"], record["keys"][0]):  # type: ignore[index]
        assert isinstance(value, str)
        assert "\n" not in value
        assert "\x1b" not in value
        assert len(value) <= MAX_FIELD_CHARS
        assert value.endswith("...")


def test_ids_must_look_like_ids(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record("act", target=Target(window="Secret Title", element="e7"))
    assert lines(log)[0]["target"] == {"w": "invalid", "e": "e7"}


def test_lists_are_capped(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record(
        "act",
        points=[Point(i, i) for i in range(MAX_POINTS + 5)],
        keys=["a"] * (MAX_KEYS + 5),
    )
    record = lines(log)[0]
    assert len(record["at"]) == MAX_POINTS  # type: ignore[arg-type]
    assert len(record["keys"]) == MAX_KEYS  # type: ignore[arg-type]


def test_record_has_no_parameter_for_free_form_data(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    with pytest.raises(TypeError):
        log.record("act", title="secret")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        log.record("act", text="secret")  # type: ignore[call-arg]


# --- type steps -----------------------------------------------------------------------------


def test_type_logs_only_len_and_classes(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record_type("act", "Hunter2 pass!", target=Target(element="e7"), duration_ms=9)
    raw = log.path.read_bytes()
    assert b"Hunter2" not in raw
    assert lines(log)[0] == {
        "ts": "2026-12-09T10:30:15.123Z",
        "level": "info",
        "tool": "act",
        "step": "type",
        "typed": {"len": 13, "classes": "digit,lower,punct,space,upper"},
        "target": {"e": "e7"},
        "result": "OK",
        "ms": 9,
    }


def test_type_empty_text(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record_type("act", "")
    assert lines(log)[0]["typed"] == {"len": 0, "classes": ""}


@pytest.mark.parametrize(
    ("text", "classes"),
    [
        ("abc", "lower"),
        ("ABC", "upper"),
        ("123", "digit"),
        (" \t\n", "space"),
        ("!?-_", "punct"),
        ("é€😀", "other"),
        ("aB3 !é", "digit,lower,other,punct,space,upper"),
        ("", ""),
    ],
)
def test_char_classes(text: str, classes: str) -> None:
    assert char_classes(text) == classes


def test_type_result_code(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record_type("act", "abcd", result=ErrorCode.PASSWORD_FIELD)
    assert lines(log)[0]["result"] == "PASSWORD_FIELD"


def _skeleton(tmp_path: Path, length: int, classes: str) -> bytes:
    log = AuditLog(tmp_path / "skeleton.jsonl", clock=fixed_clock)
    log.record_type("act", "")
    return log.path.read_bytes() + str(length).encode() + classes.encode()


@settings(max_examples=200, deadline=None)
@given(text=st.text(min_size=4, max_size=300))
def test_typed_text_never_in_log_bytes(tmp_path_factory: pytest.TempPathFactory, text: str) -> None:
    tmp = tmp_path_factory.mktemp("prop")
    log = AuditLog(tmp / "audit.jsonl", clock=fixed_clock)
    log.record_type("act", text, target=Target(window="w1", element="e2"))
    raw = log.path.read_bytes()
    # Text that is a substring of the fixed skeleton (key names, timestamp, ...) cannot be
    # told apart from the skeleton; exclude it. Anything else would be a leak.
    skeleton = raw.replace(str(len(text)).encode(), b"") + char_classes(text).encode()
    for variant in (text, json.dumps(text), json.dumps(text, ensure_ascii=False)[1:-1]):
        needle = variant.encode()
        assume(needle not in skeleton)
        assert needle not in raw
    assert text.encode("utf-8") not in raw


def test_secret_text_not_in_log_even_with_every_field(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    secret = "correct horse battery staple"  # noqa: S105 - a test fixture, not a credential
    log.record_type("act", secret, target=Target(window="w1", element="e1", role="text"))
    raw = log.path.read_bytes()
    for part in secret.split():
        assert part.encode() not in raw


# --- permissions and symlinks -----------------------------------------------------------------


def test_permissions(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.record("view")
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(log.path.parent.stat().st_mode) == 0o700


def test_permissions_tightened_when_too_open(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.path.parent.mkdir(parents=True)
    log.path.parent.chmod(0o755)
    log.path.write_text("")
    log.path.chmod(0o644)
    log.record("view")
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(log.path.parent.stat().st_mode) == 0o700


def test_symlink_is_refused(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.path.parent.mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    log.path.symlink_to(victim)
    with pytest.raises(OSError, match=r"symbolic|Too many"):
        log.record("view")
    assert victim.read_text() == "keep"


def test_dangling_symlink_is_refused(tmp_path: Path) -> None:
    log = make_log(tmp_path)
    log.path.parent.mkdir(parents=True)
    target = tmp_path / "new.txt"
    log.path.symlink_to(target)
    with pytest.raises(OSError, match=r"symbolic|Too many"):
        log.record("view")
    assert not target.exists()


# --- rotation ---------------------------------------------------------------------------------


def test_rotation_keeps_five_files(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=300)
    for i in range(60):
        log.record(f"call{i}")
    base = log.path
    names = sorted(p.name for p in base.parent.iterdir())
    assert names == [f"audit.jsonl{s}" for s in ("", ".1", ".2", ".3", ".4", ".5")]
    for name in names:
        path = base.parent / name
        assert path.stat().st_size <= 300
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # Newest records are in the active file, older ones in higher numbers.
    newest = json.loads(base.read_text().splitlines()[-1])["tool"]
    assert newest == "call59"
    first_of = [
        json.loads(p.read_text().splitlines()[0])["tool"] for p in sorted(base.parent.iterdir())
    ]
    assert first_of  # every file holds whole records
    one = json.loads((base.parent / "audit.jsonl.1").read_text().splitlines()[-1])["tool"]
    five = json.loads((base.parent / "audit.jsonl.5").read_text().splitlines()[-1])["tool"]
    assert int(one.removeprefix("call")) > int(five.removeprefix("call"))


def test_no_rotation_below_limit(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=10_000)
    for _ in range(5):
        log.record("view")
    assert [p.name for p in log.path.parent.iterdir()] == ["audit.jsonl"]


def test_oversized_record_in_empty_file_does_not_rotate(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=10)
    log.record("view")
    assert [p.name for p in log.path.parent.iterdir()] == ["audit.jsonl"]
    assert len(lines(log)) == 1


def test_rotation_with_fewer_backups(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=200, backups=2)
    for i in range(20):
        log.record(f"c{i}")
    names = sorted(p.name for p in log.path.parent.iterdir())
    assert names == ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2"]


def test_rotation_replaces_symlinked_backup_without_following(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=200, backups=1)
    log.record("first")
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    (log.path.parent / "audit.jsonl.1").symlink_to(victim)
    for i in range(5):
        log.record(f"c{i}")
    assert victim.read_text() == "keep"
    assert not (log.path.parent / "audit.jsonl.1").is_symlink()


def test_invalid_limits(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="positive"):
        AuditLog(tmp_path / "a", max_bytes=0)
    with pytest.raises(ValueError, match="positive"):
        AuditLog(tmp_path / "a", backups=0)


def test_concurrent_writes_stay_whole_lines(tmp_path: Path) -> None:
    log = make_log(tmp_path, max_bytes=2000)

    def work() -> None:
        for _ in range(30):
            log.record("view")

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for path in log.path.parent.iterdir():
        for line in path.read_text().splitlines():
            assert json.loads(line)["tool"] == "view"


# --- default path -----------------------------------------------------------------------------


def test_default_path_uses_xdg_state_home(tmp_path: Path) -> None:
    assert default_path({"XDG_STATE_HOME": str(tmp_path)}) == tmp_path / "glasshand" / "audit.jsonl"


@pytest.mark.parametrize("value", ["relative/dir", ""])
def test_default_path_ignores_relative_or_empty(value: str) -> None:
    expected = Path.home() / ".local" / "state" / "glasshand" / "audit.jsonl"
    assert default_path({"XDG_STATE_HOME": value}) == expected
    assert default_path({}) == expected


def test_default_path_reads_process_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert default_path() == tmp_path / "glasshand" / "audit.jsonl"
    log = AuditLog(clock=fixed_clock)
    assert log.path == tmp_path / "glasshand" / "audit.jsonl"
    log.record("view")
    assert os.path.exists(log.path)
