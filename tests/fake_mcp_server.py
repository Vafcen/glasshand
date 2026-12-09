"""The real MCP stdio server in front of the unit-test fakes (no X, no guardian).

Run as ``python tests/fake_mcp_server.py <workdir>`` with ``src`` and the repository root on
``PYTHONPATH``. It lets a unit test check the stdio wire format, and the raw client in
``tests/mcp_stdio.py`` that the X integration tests rely on, without any display.
"""

import asyncio
import sys
from pathlib import Path

from glasshand.server.app import serve_stdio
from tests.unit.test_app import World


def main() -> int:
    world = World(Path(sys.argv[1]))
    asyncio.run(serve_stdio(world.app()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
