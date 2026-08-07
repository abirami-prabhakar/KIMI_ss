from __future__ import annotations

import json
from pathlib import Path

from kimi.domain import Confidence, Evidence, EvidenceKind, Finding, Severity
from kimi.services.repository import IGNORED_PARTS

MCP_FILENAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json"}
SENSITIVE_ENV_MARKERS = {"TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY"}


class MCPWatch:
    def scan(self, root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for path in root.rglob("*"):
            if not path.is_file() or path.name not in MCP_FILENAMES:
                continue
            if any(part in IGNORED_PARTS for part in path.parts):
                continue
            relative = path.relative_to(root).as_posix()
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                findings.append(
                    self._finding(
                        "Invalid MCP configuration",
                        "MCP configuration could not be parsed and cannot be safely inventoried.",
                        Severity.MEDIUM,
                        relative,
                        "Validate the configuration and pin every server to an approved artifact.",
                    )
                )
                continue
            servers = payload.get("mcpServers", payload.get("servers", {}))
            for name, config in servers.items() if isinstance(servers, dict) else []:
                if not isinstance(config, dict):
                    continue
                command = str(config.get("command", ""))
                args = [str(item) for item in config.get("args", [])]
                env = config.get("env", {}) if isinstance(config.get("env", {}), dict) else {}
                if command in {"npx", "uvx", "pipx"} and not any("@" in arg for arg in args):
                    findings.append(
                        self._finding(
                            f"Unpinned MCP server: {name}",
                            "Dynamic package execution is configured without an explicit version.",
                            Severity.HIGH,
                            relative,
                            "Pin the package version and verify its artifact hash and publisher.",
                        )
                    )
                exposed = [
                    key
                    for key in env
                    if any(marker in key.upper() for marker in SENSITIVE_ENV_MARKERS)
                ]
                if exposed:
                    findings.append(
                        self._finding(
                            f"MCP server receives sensitive credentials: {name}",
                            "A tool server is configured with credential-bearing "
                            "environment values.",
                            Severity.HIGH,
                            relative,
                            "Use short-lived, least-privilege credentials and an "
                            "audited secret broker.",
                            {"environment_keys": exposed},
                        )
                    )
                if config.get("url") and not str(config["url"]).startswith("https://"):
                    findings.append(
                        self._finding(
                            f"Insecure MCP transport: {name}",
                            "Remote MCP transport does not use HTTPS.",
                            Severity.HIGH,
                            relative,
                            "Require authenticated TLS and validate the remote server identity.",
                        )
                    )
        return findings

    @staticmethod
    def _finding(
        title: str,
        description: str,
        severity: Severity,
        path: str,
        remediation: str,
        details: dict | None = None,
    ) -> Finding:
        return Finding(
            category="mcp_supply_chain",
            title=title,
            description=description,
            severity=severity,
            confidence=Confidence.HIGH,
            file_path=path,
            remediation=remediation,
            evidence=[
                Evidence(
                    kind=EvidenceKind.OBSERVED,
                    source="builtin-mcp-watch",
                    summary=f"MCP configuration evidence observed in {path}",
                    confidence=Confidence.HIGH,
                    details=details or {},
                )
            ],
        )
