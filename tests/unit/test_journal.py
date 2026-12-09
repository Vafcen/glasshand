"""Tests for the key journal: protocol, mirror, client and server (real socketpair)."""

import json
import os
import socket
import stat
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from glasshand.guardian import journal
from glasshand.guardian.journal import (
    GuardianState,
    Item,
    JournalClient,
    JournalError,
    JournalServer,
    MirrorState,
    default_mirror_path,
    read_mirror,
    write_mirror,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class Env:
    """A socketpair with a server on one end and the raw peer on the other."""

    def __init__(self, tmp_path: Path) -> None:
        self.worker, self.guardian = socket.socketpair()
        self.worker.settimeout(2.0)
        self.mirror = tmp_path / "run" / "glasshand" / "held-keys.json"
        self.clock = FakeClock()
        self.released: list[frozenset[Item]] = []
        self.server = JournalServer(self.guardian, self.mirror, self.released.append, self.clock)

    def send(self, data: bytes) -> None:
        self.worker.sendall(data)
        assert self.server.on_readable() or self.server.closed

    def close(self) -> None:
        self.worker.close()
        self.guardian.close()

    def reply(self) -> bytes:
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = self.worker.recv(64)
            if not chunk:
                break
            buf += chunk
        return buf


@pytest.fixture
def env(tmp_path: Path) -> Iterator[Env]:
    e = Env(tmp_path)
    yield e
    e.close()


def mirror_doc(path: Path) -> dict[str, object]:
    doc: dict[str, object] = json.loads(path.read_text())
    return doc


# --- server: normal flow ----------------------------------------------------------------


def test_normal_flow(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    assert env.reply() == b"OK\n"
    assert env.server.held == {Item("key", 50)}
    env.send(b"DOWN button 1\n")
    assert env.reply() == b"OK\n"
    assert mirror_doc(env.mirror) == {"version": 1, "keys": [50], "buttons": [1]}
    env.send(b"UP key 50\n")
    env.send(b"UP button 1\n")
    assert env.reply() == b"OK\nOK\n"
    assert env.server.held == frozenset()
    assert mirror_doc(env.mirror)["keys"] == []
    assert env.released == []


def test_byte_by_byte(env: Env) -> None:
    for byte in b"DOWN key 255\n":
        env.send(bytes([byte]))
    assert env.reply() == b"OK\n"
    assert env.server.held == {Item("key", 255)}


def test_multiple_messages_in_one_read(env: Env) -> None:
    env.send(b"DOWN key 8\nDOWN button 7\nUP key 8\nDOWN key 9\n")
    assert env.reply() == b"OK\nOK\nOK\nOK\n"
    assert env.server.held == {Item("button", 7), Item("key", 9)}


def test_split_across_message_boundary(env: Env) -> None:
    env.send(b"DOWN key 8\nDOWN k")
    env.send(b"ey 9\n")
    assert env.reply() == b"OK\nOK\n"
    assert len(env.server.held) == 2


def test_up_for_unheld_item_is_harmless(env: Env) -> None:
    env.send(b"UP key 40\n")
    assert env.reply() == b"OK\n"
    assert env.server.held == frozenset()
    assert not env.server.closed


def test_repeated_down_keeps_first_time(env: Env) -> None:
    env.send(b"DOWN key 40\n")
    env.clock.now = 105.0
    env.send(b"DOWN key 40\n")
    assert env.reply() == b"OK\nOK\n"
    assert env.server.overdue(105.1, 1500) == {Item("key", 40)}


# --- server: protocol errors ------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        b"DOWN key 7\n",  # below range
        b"DOWN key 256\n",
        b"DOWN button 0\n",
        b"DOWN button 8\n",
        b"DOWN key 050\n",  # leading zero
        b"DOWN key -5\n",
        b"DOWN key 1000\n",
        b"down key 50\n",
        b"DOWN  key 50\n",
        b"DOWN key 50 \n",
        b"DOWN key 50\r\n",
        b"PRESS key 50\n",
        b"DOWN mouse 1\n",
        b"DOWN key\n",
        b"\n",
        b"\xff\n",
        b"DOWN key \xd9\xa5\n",  # non-ASCII digit
    ],
)
def test_malformed_releases_everything(env: Env, line: bytes) -> None:
    env.send(b"DOWN key 50\n")
    assert env.reply() == b"OK\n"
    env.send(line)
    assert env.reply().startswith(b"ERR ")
    assert env.server.closed
    assert env.released == [frozenset({Item("key", 50)})]
    assert env.server.held == frozenset()
    assert mirror_doc(env.mirror)["keys"] == []


def test_messages_after_an_error_are_ignored(env: Env) -> None:
    env.send(b"DOWN key 50\nBOGUS\nDOWN key 51\n")
    assert env.reply() == b"OK\nERR malformed\n"
    assert env.released == [frozenset({Item("key", 50)})]
    env.server.feed(b"DOWN key 52\n")
    assert env.server.held == frozenset()
    assert env.server.on_readable() is False


def test_oversize_complete_line(env: Env) -> None:
    env.send(b"DOWN key " + b"1" * 40 + b"\n")
    assert env.reply() == b"ERR too long\n"
    assert env.server.closed


def test_oversize_without_newline(env: Env) -> None:
    env.send(b"A" * 100)
    assert env.reply() == b"ERR too long\n"
    assert env.server.closed


def test_line_exactly_at_limit_is_checked_for_syntax_not_length(env: Env) -> None:
    env.send(b"A" * (journal.MAX_LINE_BYTES - 1) + b"\n")
    assert env.reply() == b"ERR malformed\n"


def test_line_one_over_limit(env: Env) -> None:
    env.send(b"A" * journal.MAX_LINE_BYTES + b"\n")
    assert env.reply() == b"ERR too long\n"


# --- server: EOF and release_all --------------------------------------------------------


def test_eof_releases_everything(env: Env) -> None:
    env.send(b"DOWN key 50\nDOWN button 2\n")
    env.worker.close()
    assert env.server.on_readable() is False
    assert env.released == [frozenset({Item("key", 50), Item("button", 2)})]
    assert env.server.held == frozenset()
    assert mirror_doc(env.mirror) == {"version": 1, "keys": [], "buttons": []}
    assert env.server.on_readable() is False


def test_eof_with_nothing_held_does_not_call_release(env: Env) -> None:
    env.worker.close()
    env.server.serve_forever()
    assert env.released == []
    assert env.server.closed


def test_explicit_release_all_keeps_session_open(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    env.server.release_all()
    assert env.released == [frozenset({Item("key", 50)})]
    assert env.server.held == frozenset()
    assert not env.server.closed
    env.send(b"DOWN key 51\n")
    assert env.server.held == {Item("key", 51)}


def test_release_failure_keeps_state_and_mirror(env: Env) -> None:
    def boom(_: frozenset[Item]) -> None:
        raise RuntimeError("x11 gone")

    env.server._release = boom
    env.send(b"DOWN key 50\n")
    with pytest.raises(RuntimeError):
        env.server.release_all()
    assert env.server.held == {Item("key", 50)}
    assert mirror_doc(env.mirror)["keys"] == [50]


def test_recv_error_is_treated_as_eof(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    env.worker.close()
    env.server._conn.close()
    assert env.server.on_readable() is False
    assert env.released == [frozenset({Item("key", 50)})]


def test_recv_timeout_keeps_session(env: Env) -> None:
    env.server._conn.settimeout(0.01)
    assert env.server.on_readable() is True  # nothing to read: timeout, not EOF
    # on_readable restores nothing; the constructor timeout is only a send bound.
    assert not env.server.closed


def test_reply_to_dead_peer_releases(env: Env) -> None:
    env.worker.close()
    env.server.feed(b"DOWN key 50\n")  # data already "received"; the ack cannot be sent
    assert env.server.closed
    assert env.released == [frozenset({Item("key", 50)})]


def test_error_reply_to_dead_peer_still_releases(env: Env) -> None:
    env.server.feed(b"DOWN key 50\n")
    env.worker.close()
    env.server.feed(b"BOGUS\n")
    assert env.server.closed
    assert env.released == [frozenset({Item("key", 50)})]


def test_mirror_failure_refuses_down(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: Path, items: frozenset[Item]) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(journal, "write_mirror", fail)
    env.send(b"DOWN key 50\n")
    assert env.reply() == b"ERR mirror\n"
    assert env.server.held == frozenset()
    assert not env.server.closed


def test_release_all_survives_mirror_failure(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.send(b"DOWN key 50\n")

    def fail(path: Path, items: frozenset[Item]) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(journal, "write_mirror", fail)
    env.server.release_all()
    assert env.released == [frozenset({Item("key", 50)})]
    assert env.server.held == frozenset()


# --- ordering: mirror before ack --------------------------------------------------------


class SpyConn:
    """Wraps the guardian socket; snapshots the mirror at the moment an ack is sent."""

    def __init__(self, inner: socket.socket, mirror: Path) -> None:
        self.inner = inner
        self.mirror = mirror
        self.seen: list[tuple[bytes, dict[str, object]]] = []

    def recv(self, bufsize: int, /) -> bytes:
        return self.inner.recv(bufsize)

    def sendall(self, data: bytes, /) -> None:
        self.seen.append((data, mirror_doc(self.mirror)))
        self.inner.sendall(data)

    def settimeout(self, value: float | None, /) -> None:
        self.inner.settimeout(value)

    def close(self) -> None:
        self.inner.close()


def test_mirror_is_written_before_ack(tmp_path: Path) -> None:
    worker, guardian = socket.socketpair()
    mirror = tmp_path / "g" / "held-keys.json"
    spy = SpyConn(guardian, mirror)
    server = JournalServer(spy, mirror, lambda _: None)
    worker.sendall(b"DOWN key 50\nUP key 50\n")
    server.on_readable()
    assert spy.seen[0] == (b"OK\n", {"version": 1, "keys": [50], "buttons": []})
    assert spy.seen[1] == (b"OK\n", {"version": 1, "keys": [], "buttons": []})
    worker.close()
    guardian.close()


# --- mirror file ------------------------------------------------------------------------


def test_mirror_permissions(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    assert stat.S_IMODE(env.mirror.stat().st_mode) == 0o600
    assert stat.S_IMODE(env.mirror.parent.stat().st_mode) == 0o700


def test_mirror_dir_is_tightened(tmp_path: Path) -> None:
    d = tmp_path / "glasshand"
    d.mkdir(mode=0o755)
    d.chmod(0o755)
    write_mirror(d / "held-keys.json", frozenset())
    assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_atomic_write_uses_replace_and_leaves_no_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "d" / "held-keys.json"
    write_mirror(path, frozenset({Item("key", 10)}))
    calls: list[tuple[str, str]] = []
    real_replace = os.replace

    def spy(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        # At replace time the old content is still intact and the temp has the new content.
        assert json.loads(path.read_text())["keys"] == [10]
        assert json.loads(Path(src).read_text())["keys"] == [11]
        assert Path(src).parent == path.parent
        calls.append((str(src), str(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    write_mirror(path, frozenset({Item("key", 11)}))
    assert len(calls) == 1
    assert os.listdir(path.parent) == ["held-keys.json"]


def test_failed_write_keeps_old_file_and_removes_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "d" / "held-keys.json"
    write_mirror(path, frozenset({Item("key", 10)}))

    def fail(*_: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="replace failed"):
        write_mirror(path, frozenset({Item("key", 11)}))
    assert json.loads(path.read_text())["keys"] == [10]
    assert os.listdir(path.parent) == ["held-keys.json"]


def test_partial_os_write_is_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_write = os.write

    def short_write(fd: int, data: bytes | memoryview) -> int:
        return real_write(fd, bytes(data)[:3])

    monkeypatch.setattr(os, "write", short_write)
    path = tmp_path / "held-keys.json"
    write_mirror(path, frozenset({Item("key", 10), Item("button", 3)}))
    assert read_mirror(path) == MirrorState(frozenset({10}), frozenset({3}))


def test_unlink_failure_does_not_mask_original_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> None:
        raise OSError("boom")

    monkeypatch.setattr(os, "replace", fail)
    monkeypatch.setattr(os, "unlink", fail)
    with pytest.raises(OSError, match="boom"):
        write_mirror(tmp_path / "held-keys.json", frozenset())


def test_read_mirror_missing(tmp_path: Path) -> None:
    assert read_mirror(tmp_path / "nope.json") == MirrorState(frozenset(), frozenset(), False)


def test_read_mirror_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "m.json"
    write_mirror(path, frozenset({Item("key", 37), Item("key", 50), Item("button", 1)}))
    assert read_mirror(path) == MirrorState(frozenset({37, 50}), frozenset({1}), False)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{not json",
        b"\xff\xfe",
        b"[]",
        b'{"version":2,"keys":[],"buttons":[]}',
        b'{"keys":[],"buttons":[]}',
        b'{"version":1,"keys":"x","buttons":[]}',
        b'{"version":1,"keys":[],"buttons":null}',
        b'{"version":1,"keys":[7],"buttons":[]}',
        b'{"version":1,"keys":[256],"buttons":[]}',
        b'{"version":1,"keys":[true],"buttons":[]}',
        b'{"version":1,"keys":["9"],"buttons":[]}',
        b'{"version":1,"keys":[],"buttons":[8]}',
        b" " * (64 * 1024 + 1),
    ],
)
def test_read_mirror_corrupt(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "m.json"
    path.write_bytes(content)
    assert read_mirror(path) == MirrorState(frozenset(), frozenset(), True)


def test_read_mirror_unreadable_is_corrupt(tmp_path: Path) -> None:
    path = tmp_path / "dir"
    path.mkdir()  # reading a directory fails with OSError
    assert read_mirror(path).corrupt


def test_default_mirror_path() -> None:
    assert default_mirror_path({"XDG_RUNTIME_DIR": "/run/user/1000"}) == Path(
        "/run/user/1000/glasshand/held-keys.json"
    )


def test_default_mirror_path_uses_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/7")
    assert default_mirror_path() == Path("/run/user/7/glasshand/held-keys.json")


@pytest.mark.parametrize("value", [None, "", "relative/dir"])
def test_default_mirror_path_rejects_bad_runtime_dir(value: str | None) -> None:
    environ = {} if value is None else {"XDG_RUNTIME_DIR": value}
    with pytest.raises(JournalError):
        default_mirror_path(environ)


# --- overdue ----------------------------------------------------------------------------


def test_overdue_detection(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    env.clock.now += 1.0
    env.send(b"DOWN button 1\n")
    assert env.server.overdue(env.clock.now, 1500) == frozenset()
    env.clock.now += 0.6  # key held 1.6 s, button 0.6 s
    assert env.server.overdue(env.clock.now, 1500) == {Item("key", 50)}
    assert env.server.overdue(env.clock.now, 1600) == frozenset()  # exactly at limit: not over
    env.clock.now += 1.0
    assert env.server.overdue(env.clock.now, 1500) == {Item("key", 50), Item("button", 1)}
    env.send(b"UP key 50\n")
    assert env.server.overdue(env.clock.now, 1500) == {Item("button", 1)}


# --- client -----------------------------------------------------------------------------


@pytest.fixture
def pair(tmp_path: Path) -> Iterator[tuple[JournalClient, JournalServer, list[frozenset[Item]]]]:
    worker, guardian = socket.socketpair()
    released: list[frozenset[Item]] = []
    server = JournalServer(guardian, tmp_path / "g" / "held-keys.json", released.append)

    def serve() -> None:
        server.serve_forever()

    thread = threading.Thread(target=serve)
    thread.start()
    yield JournalClient(worker), server, released
    worker.close()
    thread.join(timeout=5)
    assert not thread.is_alive()


def test_client_roundtrip(
    pair: tuple[JournalClient, JournalServer, list[frozenset[Item]]],
) -> None:
    client, server, _ = pair
    client.down_key(50)
    client.down_button(3)
    assert server.held == {Item("key", 50), Item("button", 3)}
    client.up_key(50)
    client.up_button(3)
    assert server.held == frozenset()


def test_held_context_manager_journals_up_on_exception(
    pair: tuple[JournalClient, JournalServer, list[frozenset[Item]]],
) -> None:
    client, server, _ = pair
    with pytest.raises(ValueError, match="oops"), client.held("key", 50):
        assert server.held == {Item("key", 50)}
        raise ValueError("oops")
    assert server.held == frozenset()
    with client.held("button", 1):
        assert server.held == {Item("button", 1)}
    assert server.held == frozenset()


def test_client_rejects_out_of_range_locally(
    pair: tuple[JournalClient, JournalServer, list[frozenset[Item]]],
) -> None:
    client, server, _ = pair
    with pytest.raises(JournalError, match="out of range"):
        client.down_key(7)
    with pytest.raises(JournalError, match="out of range"):
        client.down_button(8)
    client.down_key(8)  # the client is still usable; nothing was sent
    assert server.held == {Item("key", 8)}


def test_held_does_not_yield_when_down_fails() -> None:
    worker, guardian = socket.socketpair()
    guardian.close()
    client = JournalClient(worker)
    entered = False
    with pytest.raises(JournalError), client.held("key", 50):
        entered = True
    assert not entered
    worker.close()


def test_client_timeout_then_broken() -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=30)
    with pytest.raises(JournalError, match="timed out"):
        client.down_key(50)  # nobody answers
    assert guardian.recv(64) == b"DOWN key 50\n"
    guardian.sendall(b"OK\n")  # a late ack must not be mistaken for the next one
    with pytest.raises(JournalError, match="broken"):
        client.up_key(50)
    worker.close()
    guardian.close()


def test_client_err_reply() -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=500)
    guardian.sendall(b"ERR mirror\n")
    with pytest.raises(JournalError, match="ERR mirror"):
        client.down_key(50)
    worker.close()
    guardian.close()


def test_client_err_does_not_poison_stream() -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=500)
    guardian.sendall(b"ERR mirror\n")
    with pytest.raises(JournalError):
        client.down_key(50)
    guardian.sendall(b"OK\n")
    client.up_key(50)
    worker.close()
    guardian.close()


@pytest.mark.parametrize("reply", [b"OKAY\n", b"HELLO\n", b"OK\nOK\n", b"X" * 40, b"\xff\n"])
def test_client_rejects_bad_reply(reply: bytes) -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=500)
    guardian.sendall(reply)
    with pytest.raises(JournalError):
        client.down_key(50)
    with pytest.raises(JournalError, match="broken"):
        client.up_key(50)
    worker.close()
    guardian.close()


def test_client_partial_ack_is_assembled() -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=2000)

    def slow_ack() -> None:
        guardian.recv(64)
        guardian.sendall(b"O")
        threading.Event().wait(0.05)  # force a second recv in the client
        guardian.sendall(b"K\n")

    thread = threading.Thread(target=slow_ack)
    thread.start()
    client.down_key(50)
    thread.join(timeout=5)
    worker.close()
    guardian.close()


def test_client_guardian_eof() -> None:
    worker, guardian = socket.socketpair()
    guardian.close()
    client = JournalClient(worker)
    with pytest.raises(JournalError):
        client.down_key(50)
    worker.close()


def test_client_guardian_closes_while_waiting() -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=2000)

    def close_after_read() -> None:
        guardian.recv(64)
        guardian.close()

    thread = threading.Thread(target=close_after_read)
    thread.start()
    with pytest.raises(JournalError, match="closed"):
        client.down_key(50)
    thread.join(timeout=5)
    worker.close()


def test_client_timeout_uses_injected_clock() -> None:
    worker, guardian = socket.socketpair()
    ticks = iter([0.0, 10.0])  # deadline computed, then already expired
    client = JournalClient(worker, ack_timeout_ms=500, clock=lambda: next(ticks))
    with pytest.raises(JournalError, match="timed out"):
        client.down_key(50)
    worker.close()
    guardian.close()


def test_worker_death_releases_via_real_socket(
    pair: tuple[JournalClient, JournalServer, list[frozenset[Item]]],
) -> None:
    client, server, released = pair
    client.down_key(50)
    client._conn.close()
    deadline_threads = threading.enumerate()
    assert deadline_threads
    for _ in range(200):
        if server.closed:
            break
        threading.Event().wait(0.01)
    assert server.closed
    assert released == [frozenset({Item("key", 50)})]


# --- property-based ---------------------------------------------------------------------

_events = st.one_of(
    st.tuples(st.booleans(), st.just("key"), st.integers(8, 255)),
    st.tuples(st.booleans(), st.just("button"), st.integers(1, 7)),
)


@settings(max_examples=150, deadline=None)
@given(
    events=st.lists(_events, max_size=40),
    chunk_sizes=st.lists(st.integers(1, 20), min_size=1, max_size=10),
)
def test_held_set_matches_model(
    tmp_path_factory: pytest.TempPathFactory,
    events: list[tuple[bool, str, int]],
    chunk_sizes: list[int],
) -> None:
    tmp = tmp_path_factory.mktemp("prop")
    e = Env(tmp)
    try:
        model: set[Item] = set()
        stream = b""
        for is_down, kind, code in events:
            stream += f"{'DOWN' if is_down else 'UP'} {kind} {code}\n".encode()
            item = Item("key" if kind == "key" else "button", code)
            if is_down:
                model.add(item)
            else:
                model.discard(item)
        pos = 0
        index = 0
        while pos < len(stream):
            size = chunk_sizes[index % len(chunk_sizes)]
            e.server.feed(stream[pos : pos + size])
            pos += size
            index += 1
        assert e.server.held == model
        state = (
            read_mirror(e.mirror) if e.mirror.exists() else MirrorState(frozenset(), frozenset())
        )
        assert state.keys == {i.code for i in model if i.kind == "key"}
        assert state.buttons == {i.code for i in model if i.kind == "button"}
        assert not state.corrupt
        e.worker.close()
        while e.server.on_readable():
            pass
        assert e.server.held == frozenset()
        read = read_mirror(e.mirror)
        assert read.keys == frozenset()
        assert read.buttons == frozenset()
        released = frozenset().union(*e.released) if e.released else frozenset()
        assert released == model
    finally:
        e.close()


@settings(max_examples=100, deadline=None)
@given(garbage=st.binary(max_size=200))
def test_arbitrary_bytes_never_leave_held_state(
    tmp_path_factory: pytest.TempPathFactory, garbage: bytes
) -> None:
    e = Env(tmp_path_factory.mktemp("fuzz"))
    try:
        e.server.feed(b"DOWN key 50\n" + garbage)
        e.worker.close()
        e.server.serve_forever()
        assert e.server.held == frozenset()
        assert e.server.closed
    finally:
        e.close()


# --- STATE: the guardian's stop and activity flags ------------------------------------------


def test_state_request_default_is_idle(env: Env) -> None:
    env.send(b"STATE\n")
    assert env.reply() == b"STATE 0 0\n"
    assert not env.server.closed


def test_state_request_reports_the_callback(tmp_path: Path) -> None:
    worker, guardian = socket.socketpair()
    worker.settimeout(2.0)
    current = [GuardianState(stopped=False, user_active=True)]
    server = JournalServer(
        guardian, tmp_path / "held-keys.json", lambda _items: None, state=lambda: current[0]
    )
    worker.sendall(b"STATE\nDOWN key 50\nSTATE\n")
    current[0] = GuardianState(stopped=True, user_active=False)
    assert server.on_readable()
    received = b""
    while received.count(b"\n") < 3:
        received += worker.recv(64)
    assert received == b"STATE 1 0\nOK\nSTATE 1 0\n"
    assert server.held == {Item("key", 50)}
    worker.close()
    guardian.close()


@pytest.mark.parametrize("line", [b"STATE 1\n", b"state\n", b" STATE\n", b"STATE?\n"])
def test_state_variants_are_protocol_errors(env: Env, line: bytes) -> None:
    env.send(b"DOWN key 50\n")
    env.reply()
    env.send(line)
    assert env.server.closed
    assert env.released == [frozenset({Item("key", 50)})]


def test_state_reply_to_dead_peer_releases(env: Env) -> None:
    env.send(b"DOWN key 50\n")
    env.reply()
    env.worker.shutdown(socket.SHUT_RD)
    env.worker.close()
    env.server.feed(b"STATE\n")
    assert env.server.closed
    assert env.released == [frozenset({Item("key", 50)})]


def test_client_state_roundtrip(
    pair: tuple[JournalClient, JournalServer, list[frozenset[Item]]],
) -> None:
    client, server, _ = pair
    assert client.state() == GuardianState(stopped=False, user_active=False)
    client.down_key(50)  # the stream stays in sync after a STATE exchange
    assert server.held == {Item("key", 50)}
    client.up_key(50)


@pytest.mark.parametrize(
    ("reply", "state"), [(b"STATE 1 1\n", (True, True)), (b"STATE 0 1\n", (False, True))]
)
def test_client_state_parses_flags(reply: bytes, state: tuple[bool, bool]) -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=500)
    guardian.sendall(reply)
    assert tuple(client.state()) == state
    assert guardian.recv(64) == b"STATE\n"
    worker.close()
    guardian.close()


@pytest.mark.parametrize("reply", [b"OK\n", b"STATE 2 0\n", b"ERR malformed\n", b"STATE 1 0 x\n"])
def test_client_state_rejects_bad_reply_and_breaks(reply: bytes) -> None:
    worker, guardian = socket.socketpair()
    client = JournalClient(worker, ack_timeout_ms=500)
    guardian.sendall(reply)
    with pytest.raises(JournalError, match="unexpected reply"):
        client.state()
    with pytest.raises(JournalError, match="broken"):
        client.state()
    worker.close()
    guardian.close()
