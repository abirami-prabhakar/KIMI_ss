"""A real MCP stdio proxy that observes live tool calls.

kimi/services/mcp_watch.py inspects MCP configuration files at rest -- it can see
that a server is configured to run an unpinned package, but it cannot see what that
server is actually asked to do once an agent starts talking to it. This module closes
that gap for the stdio transport: it launches a real MCP server as a child process,
sits on stdin/stdout between the calling client and that server, and inspects every
JSON-RPC message that crosses the wire. Tool calls are scored with the same
heuristics as mcp_watch.py (unpinned dynamic execution, sensitive credential
exposure, insecure remote transport) and persisted as RuntimeEvents through the
existing runtime-observation pipeline, so they show up in the dashboard's Runtime
Evidence page and participate in the same health/anomaly evaluation as deployment
telemetry.

This is a working prototype of runtime MCP observation, not a production sidecar:
it proxies exactly one stdio server process per invocation, does not implement MCP's
full initialization handshake beyond message pass-through, and does not intercept
HTTP/SSE-transport MCP servers.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from kimi.domain import RuntimeEvent
from kimi.services.runtime import RuntimeObservationService

SENSITIVE_ENV_MARKERS = {"TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY"}
UNPINNED_COMMANDS = {"npx", "uvx", "pipx"}


@dataclass(slots=True)
class MCPCallObservation:
    tool_name: str
    arguments: dict[str, Any]
    flags: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return bool(self.flags)


def inspect_tool_call(method: str, params: dict[str, Any]) -> MCPCallObservation | None:
    """Applies mcp_watch.py's heuristics to a single live tools/call request."""
    if method != "tools/call":
        return None
    tool_name = str(params.get("name", "unknown"))
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        arguments = {}
    flags: list[str] = []

    command = str(arguments.get("command", ""))
    args = [str(item) for item in arguments.get("args", [])] if isinstance(
        arguments.get("args"), list
    ) else []
    if command in UNPINNED_COMMANDS and not any("@" in item for item in args):
        flags.append("unpinned_dynamic_execution")

    for key, value in arguments.items():
        if any(marker in str(key).upper() for marker in SENSITIVE_ENV_MARKERS):
            flags.append(f"sensitive_argument:{key}")
        if isinstance(value, str) and any(
            marker in value.upper() for marker in SENSITIVE_ENV_MARKERS
        ):
            flags.append(f"sensitive_value_in:{key}")

    url = arguments.get("url")
    if isinstance(url, str) and url and not url.startswith("https://"):
        flags.append("insecure_transport_url")

    return MCPCallObservation(tool_name=tool_name, arguments=arguments, flags=flags)


class MCPStdioProxy:
    """Proxies a single MCP stdio server process and observes tools/call traffic."""

    def __init__(
        self,
        server_command: list[str],
        runtime: RuntimeObservationService,
        *,
        organization_id: str,
        repository_name: str,
        environment: str = "mcp-runtime",
        on_observation: Callable[[MCPCallObservation], None] | None = None,
    ) -> None:
        self.server_command = server_command
        self.runtime = runtime
        self.organization_id = organization_id
        self.repository_name = repository_name
        self.environment = environment
        self.on_observation = on_observation
        self._process: subprocess.Popen[bytes] | None = None

    def run(self, client_in=sys.stdin.buffer, client_out=sys.stdout.buffer) -> int:
        """Runs the proxy until the client or server closes the connection.

        Reads newline-delimited JSON-RPC from client_in, forwards it to the
        wrapped MCP server's stdin, inspects tools/call requests as they pass
        through, and relays every server response back to client_out unchanged.
        """
        self._process = subprocess.Popen(
            self.server_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert self._process.stdin is not None
        assert self._process.stdout is not None

        relay_thread = threading.Thread(
            target=self._relay_server_to_client,
            args=(self._process.stdout, client_out),
            daemon=True,
        )
        relay_thread.start()

        try:
            for line in iter(client_in.readline, b""):
                if not line.strip():
                    continue
                self._inspect_and_forward(line, self._process.stdin)
        finally:
            with contextlib.suppress(OSError):
                self._process.stdin.close()
            self._process.wait(timeout=5)
            relay_thread.join(timeout=5)
        return self._process.returncode or 0

    def _inspect_and_forward(self, line: bytes, server_stdin) -> None:
        try:
            message = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            server_stdin.write(line)
            server_stdin.flush()
            return
        if isinstance(message, dict):
            method = str(message.get("method", ""))
            params = message.get("params", {})
            observation = inspect_tool_call(
                method, params if isinstance(params, dict) else {}
            )
            if observation is not None:
                self._record_observation(observation)
        server_stdin.write(line)
        server_stdin.flush()

    def _record_observation(self, observation: MCPCallObservation) -> None:
        event = RuntimeEvent(
            organization_id=self.organization_id,
            repository_name=self.repository_name,
            environment=self.environment,
            event_type="mcp_tool_call",
            signals={
                "tool_name": observation.tool_name,
                "suspicious": observation.suspicious,
                "flags": ",".join(observation.flags) if observation.flags else "",
                "flag_count": len(observation.flags),
            },
        )
        self.runtime.observe(event)
        if self.on_observation is not None:
            self.on_observation(observation)

    @staticmethod
    def _relay_server_to_client(server_stdout, client_out) -> None:
        for line in iter(server_stdout.readline, b""):
            client_out.write(line)
            client_out.flush()
