"""Process harness for the supervisor tests: a real guardian and real worker processes.

Run as ``python guardian_harness.py guardian <workdir> <worker-mode> <max-hold-ms>`` (a
guardian whose release callback logs to ``<workdir>/release.log``) or, started by that guardian,
``python guardian_harness.py worker <workdir> <worker-mode> --journal-fd N``. Timestamps are
``time.monotonic()``, which is system-wide on Linux, so the tests can compare them with their own.
No X11 is involved: the release callback only appends a line to a file.
"""

import os
import signal
import sys
import time
from pathlib import Path

from glasshand.guardian.journal import Item
from glasshand.guardian.supervisor import (
    ProcessSpawner,
    Supervisor,
    SupervisorConfig,
    exit_on_guardian_eof,
    journal_client_from_fd,
    set_parent_death_signal,
)

KEYCODE = 38


def _stamp(path: Path, text: str) -> None:
    with path.open("a") as handle:
        handle.write(f"{time.monotonic():.6f} {text}\n")


def guardian(workdir: Path, mode: str, max_hold_ms: float) -> int:
    def release(items: frozenset[Item]) -> None:
        _stamp(workdir / "release.log", " ".join(f"{i.kind}:{i.code}" for i in sorted(items)))

    def argv(fd: int) -> list[str]:
        return [sys.executable, __file__, "worker", str(workdir), mode, "--journal-fd", str(fd)]

    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(sys.path)
    supervisor = Supervisor(
        ProcessSpawner(argv, env),
        release,
        workdir / "mirror" / "held-keys.json",
        config=SupervisorConfig(max_hold_ms=max_hold_ms, shutdown_grace_s=2.0),
    )
    return supervisor.run()


def worker(workdir: Path, mode: str, journal_fd: int) -> int:
    watch_fd = os.dup(journal_fd)  # same socket: for the hang-up watcher in "eof" mode
    client = journal_client_from_fd(journal_fd)
    first = not (workdir / "ran-before").exists()
    (workdir / "ran-before").touch()
    if mode == "pdeath":

        def on_term(_signum: int, _frame: object) -> None:
            _stamp(workdir / "worker.log", "sigterm")
            os._exit(0)

        signal.signal(signal.SIGTERM, on_term)
        set_parent_death_signal(signal.SIGTERM, os.getppid())
    elif mode == "eof":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # only the EOF path may end this worker
        exit_on_guardian_eof(watch_fd, lambda: _stamp(workdir / "worker.log", "eof"))
    if mode != "hold-once" or first:
        client.down_key(KEYCODE)
    _stamp(workdir / "worker.log", f"ready {os.getpid()}")
    if mode == "stdin":
        sys.stdin.buffer.read()  # blocks until the MCP client closes stdin
        _stamp(workdir / "worker.log", "stdin-eof")
        return 0
    while True:
        time.sleep(0.05)


def main(argv: list[str]) -> int:
    role, workdir, mode = argv[0], Path(argv[1]), argv[2]
    if role == "guardian":
        return guardian(workdir, mode, float(argv[3]))
    return worker(workdir, mode, int(argv[4]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
