"""No-network guard (THREAT_MODEL.md section 5.9).

``install()`` registers a ``sys.addaudithook`` hook that refuses every IP
(AF_INET / AF_INET6) socket operation and every name resolution. AF_UNIX
sockets (X11, D-Bus) are untouched. Audit hooks cannot be removed, so the
hook stays active for the life of the interpreter.

Importing this module has no side effects; the caller installs the guard
explicitly at startup.
"""

from __future__ import annotations

import logging
import socket
import sys
from typing import Any

_log = logging.getLogger("glasshand.security")

_IP_FAMILIES = frozenset({socket.AF_INET, socket.AF_INET6})

# Events whose first argument is a socket object (family read from it).
_SOCKET_EVENTS = frozenset({"socket.connect", "socket.bind", "socket.sendto"})
# Resolver events that always imply an IP lookup.
_RESOLVER_EVENTS = frozenset({"socket.gethostbyname", "socket.gethostbyaddr"})

_installed = False


def _blocked(event: str, args: tuple[Any, ...]) -> bool:
    """Return True when this audit event is an IP-network operation."""
    if event == "socket.__new__":
        # args: (self, family, type, proto); family -1 means "default" (AF_INET).
        family = args[1]
        return bool(family == -1 or family in _IP_FAMILIES)
    if event in _SOCKET_EVENTS:
        return bool(args[0].family in _IP_FAMILIES)
    if event == "socket.getaddrinfo":
        # args: (host, port, family, type, proto, flags); AF_UNSPEC resolves to IP.
        family = args[2]
        return bool(family == socket.AF_UNSPEC or family in _IP_FAMILIES)
    return event in _RESOLVER_EVENTS


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if not event.startswith("socket."):
        return
    if _blocked(event, args):
        _log.error("network access blocked: %s", event)
        msg = f"glasshand: network access is disabled ({event})"
        raise PermissionError(msg)


def install() -> None:
    """Install the audit hook. Idempotent: later calls do nothing."""
    global _installed  # noqa: PLW0603 - module-level once-flag; audit hooks are irremovable
    if _installed:
        return
    sys.addaudithook(_hook)
    _installed = True
