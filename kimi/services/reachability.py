from __future__ import annotations

import ast
import re
from pathlib import Path

from kimi.domain import Component, Confidence, Evidence, EvidenceKind, Finding, Reachability
from kimi.services.repository import LANGUAGE_MARKERS, iter_repository_files


class ReachabilityAnalyzer:
    """Conservative package-use analysis with explicit unknown states."""

    def analyze(
        self, root: Path, components: list[Component], findings: list[Finding]
    ) -> list[Finding]:
        source = self._source_text(root)
        python_imports = self._python_imports(root)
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
            evidence_source = "builtin-import-analysis"
            confidence = Confidence.MEDIUM
            if component.ecosystem.lower() == "pypi":
                module = component.name.lower().replace("-", "_").split(".", 1)[0]
                matches = sorted(python_imports.get(module, set()))
                evidence_source = "python-ast-import-analysis"
                confidence = Confidence.HIGH
            else:
                patterns = package_patterns(component.name, component.ecosystem)
                matches = [
                    path
                    for path, text in source.items()
                    if any(pattern.search(text) for pattern in patterns)
                ]
            if matches:
                finding.reachability = Reachability.REACHABLE
                finding.evidence.append(
                    Evidence(
                        kind=EvidenceKind.OBSERVED,
                        source=evidence_source,
                        summary=f"Dependency use observed in {len(matches)} source file(s)",
                        confidence=confidence,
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
        for path in iter_repository_files(root):
            if not path.is_file() or path.suffix.lower() not in LANGUAGE_MARKERS:
                continue
            try:
                if path.stat().st_size <= 2_000_000:
                    result[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
        return result

    @staticmethod
    def _python_imports(root: Path) -> dict[str, set[str]]:
        imports: dict[str, set[str]] = {}
        for path in iter_repository_files(root):
            if path.suffix.lower() != ".py":
                continue
            try:
                if not path.is_file() or path.stat().st_size > 2_000_000:
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            relative = path.relative_to(root).as_posix()
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    imports.setdefault(name.split(".", 1)[0].lower(), set()).add(relative)
        return imports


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
