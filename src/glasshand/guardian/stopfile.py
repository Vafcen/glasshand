"""The stop file ``$XDG_RUNTIME_DIR/glasshand/STOP`` (DESIGN.md §1.1, THREAT_MODEL.md §5.3).

``glasshand stop`` calls :func:`create_stop_file`; the worker calls :func:`stop_requested` before
every step and the guardian polls a :class:`StopWatcher` every ``POLL_INTERVAL_S`` (200 ms).

Removing the file does NOT clear a stop. The watcher latches the first time it sees the file, and
a latched stop only ends when the bridge is restarted (a new process starts with a new watcher,
and the operator removes the stale file first). No tool can clear it.

Fail closed: the file counts as present if it exists as any kind of entry (a symlink or directory
planted under that name stops the bridge too), and also when its state cannot be read for any
reason other than "it is not there". A missing or relative ``XDG_RUNTIME_DIR`` is an error
(:class:`StopFileError`), so the guardian refuses to start rather than watch nothing.
"""

import os
from pathlib import Path

POLL_INTERVAL_S = 0.2
STOP_FILE_NAME = "STOP"
_DIR_NAME = "glasshand"


class StopFileError(Exception):
    """The stop-file location cannot be determined or created."""


def stop_file_path(environ: dict[str, str] | None = None) -> Path:
    """Return ``$XDG_RUNTIME_DIR/glasshand/STOP``; raise if the variable is unusable."""
    env = os.environ if environ is None else environ
    runtime = env.get("XDG_RUNTIME_DIR", "")
    if not runtime or not os.path.isabs(runtime):
        msg = "XDG_RUNTIME_DIR is not set to an absolute path"
        raise StopFileError(msg)
    return Path(runtime) / _DIR_NAME / STOP_FILE_NAME


def create_stop_file(path: Path | None = None) -> Path:
    """Create the stop file (and its 0700 directory); idempotent. Return its path.

    The file is created 0600 and never follows a symlink at its own name. Raises ``OSError`` if
    it cannot be created and :class:`StopFileError` if the location is unusable.
    """
    target = stop_file_path() if path is None else path
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target.parent.chmod(0o700)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.close(fd)
    return target


def stop_requested(path: Path | None = None) -> bool:
    """Cheap check: a single ``lstat``. See the module docstring for the fail-closed rules."""
    target = stop_file_path() if path is None else path
    try:
        os.lstat(target)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


class StopWatcher:
    """Latching view of the stop file; ``poll()`` is meant to run every 200 ms."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = stop_file_path() if path is None else path
        self._latched = False

    @property
    def latched(self) -> bool:
        """Whether a stop was seen. Never goes back to ``False`` for this object."""
        return self._latched

    def poll(self) -> bool:
        """Check the file; once it was seen, keep returning ``True`` even if it is removed."""
        if not self._latched and stop_requested(self._path):
            self._latched = True
        return self._latched
