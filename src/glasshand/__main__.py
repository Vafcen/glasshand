"""Command-line entry point. Subcommands (serve, release, stop, doctor) come in later tasks."""

from glasshand import __version__


def main() -> int:
    """Print the version and return the process exit code."""
    print(f"glasshand {__version__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
