"""Command-line entry point.

``serve`` (what the MCP client runs: the guardian, which starts the worker), ``stop`` (emergency
stop through the stop file), ``release`` (manual recovery), ``doctor`` (read-only check of the
setup) and ``--version``. ``worker`` is internal: only the guardian starts it, with the journal
socket it inherits.
"""

import argparse
import logging
import os
import sys
from collections.abc import Sequence

from glasshand import __version__
from glasshand.doctor import doctor
from glasshand.errors import GlasshandError
from glasshand.guardian.cleanup import release_everything
from glasshand.guardian.journal import JournalError, default_mirror_path
from glasshand.guardian.serve import serve
from glasshand.guardian.stopfile import StopFileError, create_stop_file
from glasshand.server.worker import run_worker
from glasshand.x11.connection import XConnection, XConnectionError

EXIT_FAILURE = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="glasshand")
    parser.add_argument("--version", action="version", version=f"glasshand {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser(
        "serve",
        help="run the MCP server over stdio (configure this command in the MCP client)",
        description="Start the guardian on the X display named by DISPLAY (local only); it "
        "starts the worker that serves MCP over stdin/stdout.",
    )
    sub.add_parser(
        "stop",
        help="emergency stop: refuse every further action until the bridge is restarted",
        description="Create $XDG_RUNTIME_DIR/glasshand/STOP. The running bridge releases "
        "every key and refuses all actions; remove the file and restart the bridge to clear it.",
    )
    sub.add_parser(
        "doctor",
        help="check the setup and list the open windows' WM_CLASS and executable (read-only)",
        description="Check the config file, the environment and the X display, and list every "
        "window with the values an allowlist entry needs. It only reads.",
    )
    worker = sub.add_parser("worker")  # internal: no help entry
    worker.add_argument("--journal-fd", type=int, required=True)
    worker.add_argument("--display", required=True)
    worker.add_argument("--notice", action="append", default=[])
    release = sub.add_parser(
        "release",
        help="release every key and mouse button that may be stuck (manual recovery)",
        description="Release keys listed in the journal mirror, every modifier and mouse "
        "buttons 1-3. Run from a TTY or SSH as: DISPLAY=:0 glasshand release",
    )
    release.add_argument(
        "--display",
        help="local X display such as ':0' (default: the DISPLAY environment variable)",
    )
    return parser


def _release(display: str | None) -> int:
    # DISPLAY is read here and only here: this command exists for manual recovery.
    target = display if display is not None else os.environ.get("DISPLAY")
    if not target:
        print("glasshand: no display given (use --display or set DISPLAY)", file=sys.stderr)
        return EXIT_USAGE
    try:
        mirror_path = default_mirror_path()
        conn = XConnection.open(target)
    except ValueError as exc:
        print(f"glasshand: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (JournalError, XConnectionError) as exc:
        print(f"glasshand: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    try:
        report = release_everything(conn, mirror_path)
    except GlasshandError as exc:
        print(f"glasshand: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    finally:
        conn.close()
    corrupt = " (journal mirror was corrupt)" if report.mirror_corrupt else ""
    print(
        f"released {report.keys_released} keys and {report.buttons_released} buttons, "
        f"{report.failures} failures{corrupt}"
    )
    return EXIT_FAILURE if report.failures else 0


def _stop() -> int:
    try:
        path = create_stop_file()
    except (StopFileError, OSError) as exc:
        print(f"glasshand: cannot create the stop file: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    print(f"stop requested: {path} (remove it and restart the bridge to clear the stop)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    logging.basicConfig(level=logging.WARNING, format="glasshand: %(message)s")
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "release":
        return _release(args.display)
    if args.command == "serve":
        return serve()
    if args.command == "stop":
        return _stop()
    if args.command == "doctor":
        return doctor(os.environ)
    if args.command == "worker":
        return run_worker(args.journal_fd, args.display, args.notice)
    parser.print_usage(sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
