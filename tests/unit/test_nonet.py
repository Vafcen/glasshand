"""Tests for security/nonet.py.

Audit hooks cannot be removed, so installing one in the pytest process would
poison every later test. Each scenario therefore runs in a child interpreter.
"""

# subprocess is banned in src (QUALITY.md section 3); here it is the only way to
# exercise an irremovable audit hook without contaminating the test process.
# The tests/** per-file ignore of TID251 in pyproject.toml already permits the import;
# S603 (subprocess call) is ignored for this file only. The argv is fixed, no shell.
# ruff: noqa: S603

from __future__ import annotations

import socket
import subprocess
import sys
import textwrap

import pytest

from glasshand.security import nonet

_PRELUDE = "import logging, socket, sys\nfrom glasshand.security import nonet\n"


def _run(
    body: str, *, install: bool = True, pre_install: str = ""
) -> subprocess.CompletedProcess[str]:
    code = _PRELUDE + pre_install + ("nonet.install()\n" if install else "") + textwrap.dedent(body)
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env={"PYTHONPATH": "src"},
    )


def _expect_blocked(body: str) -> None:
    result = _run(
        "try:\n"
        + textwrap.indent(textwrap.dedent(body), "    ")
        + "\nexcept PermissionError:\n    print('BLOCKED')\n"
    )
    assert result.returncode == 0, result.stderr
    assert "BLOCKED" in result.stdout


def test_import_does_not_install_hook() -> None:
    result = _run(
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.close()
        print("OK")
        """,
        install=False,
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_af_inet_creation_blocked() -> None:
    _expect_blocked("socket.socket(socket.AF_INET, socket.SOCK_STREAM)")


def test_af_inet6_creation_blocked() -> None:
    _expect_blocked("socket.socket(socket.AF_INET6, socket.SOCK_STREAM)")


def test_default_family_creation_blocked() -> None:
    _expect_blocked("socket.socket()")


def test_create_connection_blocked() -> None:
    _expect_blocked("socket.create_connection(('1.1.1.1', 53), timeout=1)")


def test_getaddrinfo_blocked() -> None:
    _expect_blocked("socket.getaddrinfo('localhost', 80)")


def test_getaddrinfo_explicit_family_blocked() -> None:
    _expect_blocked("socket.getaddrinfo('localhost', 80, socket.AF_INET)")


def test_gethostbyname_blocked() -> None:
    _expect_blocked("socket.gethostbyname('localhost')")


def test_gethostbyaddr_blocked() -> None:
    _expect_blocked("socket.gethostbyaddr('127.0.0.1')")


def test_bind_sendto_connect_blocked() -> None:
    # The socket is created before install() so only bind/sendto/connect are tested.
    result = _run(
        """
        for op in (lambda: s.bind(("127.0.0.1", 0)),
                   lambda: s.sendto(b"x", ("127.0.0.1", 9)),
                   lambda: s.connect(("127.0.0.1", 9))):
            try:
                op()
            except PermissionError:
                print("BLOCKED")
        """,
        pre_install="s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("BLOCKED") == 3


def test_af_unix_still_works() -> None:
    result = _run(
        """
        a, b = socket.socketpair()
        a.sendall(b"ping")
        assert b.recv(4) == b"ping"
        a.close()
        b.close()
        print("OK")
        """
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_install_twice_is_fine() -> None:
    result = _run(
        """
        nonet.install()
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except PermissionError:
            print("BLOCKED")
        """
    )
    assert result.returncode == 0, result.stderr
    assert "BLOCKED" in result.stdout


def test_block_is_logged() -> None:
    result = _run(
        """
        logging.basicConfig(stream=sys.stdout, format="%(name)s:%(message)s")
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except PermissionError:
            pass
        """
    )
    assert result.returncode == 0, result.stderr
    assert "glasshand.security:network access blocked: socket.__new__" in result.stdout


# In-process tests of the pure decision logic (the hook is never registered here;
# child-process code is not measured by coverage).


class _FakeSock:
    def __init__(self, family: int) -> None:
        self.family = family


def test_hook_ignores_unrelated_events() -> None:
    nonet._hook("open", ("/etc/passwd", "r", 0))
    nonet._hook("exec", ())


def test_hook_allows_unix_and_raises_on_inet() -> None:
    nonet._hook("socket.__new__", (None, socket.AF_UNIX, socket.SOCK_STREAM, 0))
    nonet._hook("socket.connect", (_FakeSock(socket.AF_UNIX), "/run/x11/X0"))
    nonet._hook("socket.getaddrinfo", ("x", 0, socket.AF_UNIX, 0, 0, 0))
    with pytest.raises(PermissionError):
        nonet._hook("socket.connect", (_FakeSock(socket.AF_INET6), ("::1", 1)))
    with pytest.raises(PermissionError):
        nonet._hook("socket.getaddrinfo", ("x", 0, socket.AF_UNSPEC, 0, 0, 0))
    with pytest.raises(PermissionError):
        nonet._hook("socket.gethostbyname", ("x",))


def test_import_does_not_register_hook_in_process() -> None:
    assert nonet._installed is False


def test_install_registers_once_in_process(monkeypatch: pytest.MonkeyPatch) -> None:
    registered: list[object] = []
    monkeypatch.setattr(sys, "addaudithook", registered.append)
    monkeypatch.setattr(nonet, "_installed", False)
    nonet.install()
    nonet.install()
    assert registered == [nonet._hook]
