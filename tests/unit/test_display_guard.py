import pytest
from tests.display_guard import ENV_VAR, UnsafeDisplayError, resolve_test_display


def test_unset_returns_none() -> None:
    assert resolve_test_display({}) is None


def test_empty_returns_none() -> None:
    assert resolve_test_display({ENV_VAR: "  "}) is None


def test_display_variable_is_never_used() -> None:
    assert resolve_test_display({"DISPLAY": ":99"}) is None
    assert resolve_test_display({"DISPLAY": ":0"}) is None


@pytest.mark.parametrize("value", [":99", ":2", ":10", ":99.0"])
def test_accepts_isolated_displays(value: str) -> None:
    assert resolve_test_display({ENV_VAR: value}) == value


@pytest.mark.parametrize("value", [":0", ":1", ":0.0", ":1.0", ":00", ":01"])
def test_refuses_real_desktop_displays(value: str) -> None:
    with pytest.raises(UnsafeDisplayError):
        resolve_test_display({ENV_VAR: value})


@pytest.mark.parametrize("value", ["localhost:0", "host:99", "99", ":", ":abc", "unix:/tmp/x"])
def test_refuses_non_local_or_malformed(value: str) -> None:
    with pytest.raises(UnsafeDisplayError):
        resolve_test_display({ENV_VAR: value})
