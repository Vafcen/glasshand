"""Safety guard: integration tests may only use an isolated, explicitly named test display.

The display comes from ``GLASSHAND_TEST_DISPLAY`` only. ``DISPLAY`` is never consulted, so a
test run can never reach the developer's real desktop by accident.
"""

import re
from collections.abc import Mapping

ENV_VAR = "GLASSHAND_TEST_DISPLAY"

# Display numbers that normally belong to a real desktop session.
FORBIDDEN_DISPLAYS = frozenset({0, 1})

_LOCAL_DISPLAY = re.compile(r":(?P<number>\d+)(?:\.\d+)?")


class UnsafeDisplayError(RuntimeError):
    """The configured test display is malformed or could be a real desktop."""


def resolve_test_display(env: Mapping[str, str]) -> str | None:
    """Return the test display from ``env``, ``None`` if unset, or raise if unsafe."""
    value = env.get(ENV_VAR, "").strip()
    if not value:
        return None
    match = _LOCAL_DISPLAY.fullmatch(value)
    if match is None:
        msg = f"{ENV_VAR}={value!r} is not a local display such as ':99'"
        raise UnsafeDisplayError(msg)
    if int(match["number"]) in FORBIDDEN_DISPLAYS:
        msg = f"{ENV_VAR}={value!r} may be a real desktop; refusing to run integration tests"
        raise UnsafeDisplayError(msg)
    return value
