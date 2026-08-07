from __future__ import annotations

import re
from contextlib import suppress
from dataclasses import dataclass

import httpx

from kimi.domain import (
    Component,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
)


@dataclass(frozen=True, slots=True)
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    affected_below: str | None
    fixed_version: str | None
    severity: Severity
    title: str
    category: str = "vulnerability"
    malicious: bool = False


# Offline baseline keeps local scans deterministic. Production deployments should
# enable synchronized OSV, KEV, EPSS, and commercial intelligence providers.
OFFLINE_ADVISORIES = (
    Advisory(
        "GHSA-35jh-r3h4-6jhm",
        "npm",
        "lodash",
        "4.17.21",
        "4.17.21",
        Severity.HIGH,
        "Command injection in lodash",
    ),
    Advisory(
        "CVE-2024-35195",
        "PyPI",
        "requests",
        "2.32.0",
        "2.32.0",
        Severity.MEDIUM,
        "Requests proxy credential exposure during redirects",
    ),
    Advisory(
        "MAL-KIMI-DEMO-001",
        "npm",
        "kimi-typosquat-demo",
        None,
        None,
        Severity.CRITICAL,
        "Known malicious demonstration package",
        category="malicious_package",
        malicious=True,
    ),
)


class VulnerabilityIntelligence:
    def __init__(self, osv_api_url: str, enable_external: bool = False) -> None:
        self.osv_api_url = osv_api_url
        self.enable_external = enable_external

    async def findings(self, components: list[Component]) -> list[Finding]:
        results = self._offline_findings(components)
        if self.enable_external and components:
            with suppress(httpx.HTTPError, ValueError, KeyError):
                results.extend(await self._osv_findings(components))
        return self._deduplicate(results)

    def _offline_findings(self, components: list[Component]) -> list[Finding]:
        findings: list[Finding] = []
        for component in components:
            for advisory in OFFLINE_ADVISORIES:
                if component.ecosystem.lower() != advisory.ecosystem.lower():
                    continue
                if component.name.lower() != advisory.package.lower():
                    continue
                if advisory.affected_below and not version_less_than(
                    component.version, advisory.affected_below
                ):
                    continue
                findings.append(self._from_advisory(component, advisory, "offline-baseline"))
        return findings

    async def _osv_findings(self, components: list[Component]) -> list[Finding]:
        queries = [
            {
                "package": {"name": component.name, "ecosystem": component.ecosystem},
                "version": component.version,
            }
            for component in components
            if component.version not in {"unknown", "unresolved"}
        ]
        if not queries:
            return []
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(self.osv_api_url, json={"queries": queries})
            response.raise_for_status()
        payload = response.json()
        findings: list[Finding] = []
        queried_components = [
            component
            for component in components
            if component.version not in {"unknown", "unresolved"}
        ]
        for component, result in zip(queried_components, payload.get("results", []), strict=False):
            for vulnerability in result.get("vulns", []):
                severity = osv_severity(vulnerability)
                advisory = Advisory(
                    advisory_id=vulnerability.get("id", "OSV-UNKNOWN"),
                    ecosystem=component.ecosystem,
                    package=component.name,
                    affected_below=None,
                    fixed_version=find_fixed_version(vulnerability),
                    severity=severity,
                    title=vulnerability.get("summary")
                    or vulnerability.get("details", "OSV finding")[:160],
                    category="malicious_package"
                    if str(vulnerability.get("id", "")).startswith("MAL-")
                    else "vulnerability",
                    malicious=str(vulnerability.get("id", "")).startswith("MAL-"),
                )
                findings.append(self._from_advisory(component, advisory, "OSV.dev"))
        return findings

    @staticmethod
    def _from_advisory(component: Component, advisory: Advisory, source: str) -> Finding:
        remediation = (
            f"Upgrade {component.name} to {advisory.fixed_version} or later."
            if advisory.fixed_version
            else f"Quarantine and remove {component.name}; no safe version is established."
        )
        return Finding(
            category=advisory.category,
            title=advisory.title,
            description=(
                f"{component.name} {component.version} matches advisory {advisory.advisory_id}."
            ),
            severity=advisory.severity,
            confidence=Confidence.HIGH,
            component_purl=component.purl,
            advisory_id=advisory.advisory_id,
            remediation=remediation,
            factors={
                "known_malicious": advisory.malicious,
                "fixed_version": advisory.fixed_version or "",
                "direct_dependency": component.direct,
                "development_dependency": component.development,
            },
            evidence=[
                Evidence(
                    kind=EvidenceKind.OBSERVED,
                    source=source,
                    summary=f"Package version matched {advisory.advisory_id}",
                    confidence=Confidence.HIGH,
                    details={
                        "package": component.name,
                        "version": component.version,
                        "ecosystem": component.ecosystem,
                        "fixed_version": advisory.fixed_version,
                    },
                )
            ],
        )

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        by_key: dict[tuple[str | None, str | None], Finding] = {}
        for finding in findings:
            key = (finding.advisory_id, finding.component_purl)
            if key not in by_key:
                by_key[key] = finding
            else:
                by_key[key].evidence.extend(finding.evidence)
        return list(by_key.values())


def _version_tuple(version: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", version.split("+")[0].split("-")[0])
    return tuple(int(item) for item in numbers[:4]) or (0,)


def version_less_than(current: str, boundary: str) -> bool:
    return _version_tuple(current) < _version_tuple(boundary)


def find_fixed_version(vulnerability: dict) -> str | None:
    candidates: list[str] = []
    for affected in vulnerability.get("affected", []):
        for range_item in affected.get("ranges", []):
            for event in range_item.get("events", []):
                if event.get("fixed"):
                    candidates.append(event["fixed"])
    return sorted(candidates, key=_version_tuple)[0] if candidates else None


def osv_severity(vulnerability: dict) -> Severity:
    text = " ".join(
        str(item.get("score", "")) for item in vulnerability.get("severity", [])
    ).lower()
    if "critical" in text:
        return Severity.CRITICAL
    numeric = re.findall(r"(?:^|/)(\d+(?:\.\d+)?)", text)
    score = max((float(item) for item in numeric), default=0.0)
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.MEDIUM
