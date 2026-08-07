from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from kimi.domain import Confidence, Evidence, EvidenceKind, Finding, Severity
from kimi.services.repository import IGNORED_PARTS


@dataclass(frozen=True, slots=True)
class ReviewRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    remediation: str
    description: str


RULES = (
    ReviewRule(
        "secret-private-key",
        "Private key material committed",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        "Remove the key, rotate it immediately, and use a managed secret store.",
        "Private-key material appears in source control.",
    ),
    ReviewRule(
        "secret-generic-token",
        "Potential hardcoded credential",
        re.compile(r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
        Severity.HIGH,
        "Move credentials to a secret manager and rotate exposed values.",
        "A credential-like value is directly assigned in source code.",
    ),
    ReviewRule(
        "python-shell-true",
        "Shell command execution enabled",
        re.compile(r"subprocess\.(?:run|Popen|call)\([^\n]*shell\s*=\s*True"),
        Severity.HIGH,
        "Pass an argument list without shell=True and validate all external input.",
        "Shell execution can enable command injection when input is not strictly controlled.",
    ),
    ReviewRule(
        "dynamic-eval",
        "Dynamic code evaluation",
        re.compile(r"\beval\s*\("),
        Severity.HIGH,
        "Replace dynamic execution with a constrained parser or explicit dispatch table.",
        "Dynamic evaluation may execute attacker-controlled input.",
    ),
    ReviewRule(
        "sql-string-construction",
        "Potential SQL injection",
        re.compile(r"(?i)(?:execute|query)\s*\(\s*(?:f[\"']|[\"'][^\n]*(?:%s|\{))"),
        Severity.HIGH,
        "Use parameterized queries and keep values separate from SQL syntax.",
        "SQL appears to be constructed through interpolation.",
    ),
    ReviewRule(
        "javascript-child-process",
        "Potential command injection",
        re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`|[^\n]*\+)"),
        Severity.HIGH,
        "Use spawn/execFile with a fixed executable and validated argument list.",
        "A shell command appears to be dynamically constructed.",
    ),
)


TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".rb",
    ".cs",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".env",
}


class AICodeReviewer:
    """Evidence-first static reviewer; an LLM adapter can enrich explanations later."""

    max_file_size = 2_000_000

    def review(self, root: Path, changed_files: list[str] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        paths = self._paths(root, changed_files or [])
        for path in paths:
            try:
                if path.stat().st_size > self.max_file_size:
                    continue
                content = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            relative = path.relative_to(root).as_posix()
            for line_number, line in enumerate(content.splitlines(), 1):
                for rule in RULES:
                    match = rule.pattern.search(line)
                    if not match:
                        continue
                    redacted = line.strip()
                    if "secret" in rule.rule_id or "key" in rule.rule_id:
                        redacted = "[credential-like value redacted]"
                    findings.append(
                        Finding(
                            category="code_security",
                            title=rule.title,
                            description=rule.description,
                            severity=rule.severity,
                            confidence=Confidence.MEDIUM,
                            file_path=relative,
                            line=line_number,
                            remediation=rule.remediation,
                            evidence=[
                                Evidence(
                                    kind=EvidenceKind.OBSERVED,
                                    source=f"builtin-rule:{rule.rule_id}",
                                    summary=f"Pattern matched at {relative}:{line_number}",
                                    confidence=Confidence.MEDIUM,
                                    details={"redacted_excerpt": redacted[:180]},
                                )
                            ],
                        )
                    )
        return findings

    def _paths(self, root: Path, changed_files: list[str]) -> list[Path]:
        if changed_files:
            resolved: list[Path] = []
            for item in changed_files:
                candidate = (root / item).resolve()
                try:
                    candidate.relative_to(root)
                except ValueError:
                    continue
                if candidate.is_file():
                    resolved.append(candidate)
            return resolved
        return [
            path
            for path in root.rglob("*")
            if path.is_file()
            and not any(part in IGNORED_PARTS for part in path.parts)
            and (path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(".env"))
        ]
