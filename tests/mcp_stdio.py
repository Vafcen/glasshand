"""A minimal MCP client over a child process's stdio, for end-to-end tests.

Raw JSON-RPC lines instead of the SDK client: the tests need the process itself (to close its
stdin, signal it and wait for it), and a hand-written exchange also pins the wire format the
server must speak. It uses the initialize handshake of protocol revision ``PROTOCOL_VERSION``.
"""

import json
import os
import select
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, Any

PROTOCOL_VERSION = "2025-11-25"
DEFAULT_TIMEOUT_S = 20.0


class McpError(AssertionError):
    """The server answered with a JSON-RPC error or did not answer in time."""


class McpProcess:
    """One server process; stderr goes to ``stderr_path`` for the test report."""

    def __init__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        stderr_path: Path,
        cwd: Path | None = None,
    ) -> None:
        self._stderr: IO[bytes] = stderr_path.open("wb")
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv chosen by the test
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            env=dict(env),
            cwd=cwd,
        )
        self._buffer = bytearray()
        self._next_id = 1

    # -- protocol -----------------------------------------------------------------------

    def initialize(self, timeout_s: float = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "glasshand-tests", "version": "0"},
            },
            timeout_s,
        )
        self.notify("notifications/initialized")
        return result

    def list_tools(self, timeout_s: float = DEFAULT_TIMEOUT_S) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = self.request("tools/list", {}, timeout_s)["tools"]
        return tools

    def call_tool(
        self, name: str, arguments: Mapping[str, Any], timeout_s: float = DEFAULT_TIMEOUT_S
    ) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": dict(arguments)}, timeout_s)

    @staticmethod
    def text(result: Mapping[str, Any]) -> str:
        """The first text block of a tool result."""
        for block in result["content"]:
            if block["type"] == "text":
                return str(block["text"])
        raise McpError(f"no text in {result!r}")

    def request(self, method: str, params: Mapping[str, Any], timeout_s: float) -> dict[str, Any]:
        return self.response(self.send_request(method, params), timeout_s)

    def send_request(self, method: str, params: Mapping[str, Any]) -> int:
        """Send a request without waiting; returns its id for :meth:`response`."""
        request_id = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        return request_id

    def response(self, request_id: int, timeout_s: float) -> dict[str, Any]:
        """Wait for the result of request ``request_id``."""
        method = f"request {request_id}"
        deadline = time.monotonic() + timeout_s
        while True:
            message = self._read(deadline)
            if message.get("id") != request_id:
                continue  # a notification or a server request: not used by these tests
            if "error" in message:
                raise McpError(f"{method} failed: {message['error']!r}")
            result: dict[str, Any] = message["result"]
            return result

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)

    # -- process ------------------------------------------------------------------------

    def close_stdin(self) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.close()

    def wait(self, timeout_s: float) -> int:
        return self.proc.wait(timeout=timeout_s)

    def kill(self) -> None:
        """Last-resort cleanup by PID (never by name); always closes the pipes."""
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None and not stream.closed:
                stream.close()
        self._stderr.close()

    # -- framing ------------------------------------------------------------------------

    def _send(self, message: Mapping[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self.proc.stdin.flush()

    def _read(self, deadline: float) -> dict[str, Any]:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline])
                del self._buffer[: newline + 1]
                if line.strip():
                    message: dict[str, Any] = json.loads(line)
                    return message
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError("timed out waiting for the server")
            readable, _, _ = select.select([fd], [], [], remaining)
            if readable:
                chunk = os.read(fd, 65536)
                if not chunk:
                    raise McpError("the server closed its stdout")
                self._buffer.extend(chunk)
