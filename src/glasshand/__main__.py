"""Command-line entry point.

Implemented: ``release`` and ``--version``. ``serve``, ``stop`` and ``doctor`` come in later
tasks and are deliberately absent until they work.
"""

import argparse
import logging
import os
import sys
from collections.abc import Sequence

from glasshand import __version__
from glasshand.errors import GlasshandError
from glasshand.guardian.cleanup import release_everything
from glasshand.guardian.journal import JournalError, default_mirror_path
from glasshand.x11.connection import XConnection, XConnectionError

EXIT_FAILURE = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="glasshand")
    parser.add_argument("--version", action="version", version=f"glasshand {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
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


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    logging.basicConfig(level=logging.WARNING, format="glasshand: %(message)s")
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "release":
        return _release(args.display)
    parser.print_usage(sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
