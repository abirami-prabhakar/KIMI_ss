from __future__ import annotations

import re
from pathlib import Path

from kimi.domain import Component, Confidence, Evidence, EvidenceKind, Finding, Reachability
from kimi.services.repository import IGNORED_PARTS, LANGUAGE_MARKERS


class ReachabilityAnalyzer:
    """Conservative package-use analysis with explicit unknown states."""

    def analyze(
        self, root: Path, components: list[Component], findings: list[Finding]
    ) -> list[Finding]:
        source = self._source_text(root)
        by_purl = {component.purl: component for component in components}
        for finding in findings:
            if not finding.component_purl:
                continue
            component = by_purl.get(finding.component_purl)
            if not component:
                finding.reachability = Reachability.UNKNOWN
                continue
            if finding.category == "malicious_package":
                # Malicious install hooks do not require application imports.
                finding.reachability = Reachability.CONDITIONALLY_REACHABLE
                finding.evidence.append(
                    Evidence(
                        kind=EvidenceKind.INFERRED,
                        source="reachability-policy",
                        summary="Malicious packages may execute during installation",
                        confidence=Confidence.HIGH,
                    )
                )
                continue
            patterns = package_patterns(component.name, component.ecosystem)
            matches = [
                path for path, text in source.items() if any(p.search(text) for p in patterns)
            ]
            if matches:
                finding.reachability = Reachability.REACHABLE
                finding.evidence.append(
                    Evidence(
                        kind=EvidenceKind.OBSERVED,
                        source="builtin-import-analysis",
                        summary=f"Dependency use observed in {len(matches)} source file(s)",
                        confidence=Confidence.MEDIUM,
                        details={"files": matches[:20]},
                    )
                )
            elif component.direct:
                finding.reachability = Reachability.UNREACHABLE
                finding.confidence = Confidence.LOW
                finding.evidence.append(
                    Evidence(
                        kind=EvidenceKind.INFERRED,
                        source="builtin-import-analysis",
                        summary="No direct import found; dynamic use remains possible",
                        confidence=Confidence.LOW,
                    )
                )
            else:
                finding.reachability = Reachability.UNKNOWN
        return findings

    @staticmethod
    def _source_text(root: Path) -> dict[str, str]:
        result: dict[str, str] = {}
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in LANGUAGE_MARKERS:
                continue
            if any(part in IGNORED_PARTS for part in path.parts):
                continue
            try:
                if path.stat().st_size <= 2_000_000:
                    result[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
        return result


def package_patterns(name: str, ecosystem: str) -> list[re.Pattern[str]]:
    escaped = re.escape(name)
    short = re.escape(name.split("/")[-1].replace("-", "_"))
    if ecosystem.lower() == "npm":
        return [
            re.compile(rf"(?:from\s+|require\s*\(\s*)[\"']{escaped}(?:/[^\"']*)?[\"']"),
            re.compile(rf"import\s*[\"']{escaped}(?:/[^\"']*)?[\"']"),
        ]
    if ecosystem.lower() == "pypi":
        return [re.compile(rf"(?:^|\n)\s*(?:from|import)\s+{short}\b")]
    return [re.compile(rf"\b{short}\b")]
