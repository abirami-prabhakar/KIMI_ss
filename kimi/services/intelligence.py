from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
from anyio import CapacityLimiter, create_task_group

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
    aliases: tuple[str, ...] = ()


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
        aliases=("CVE-2021-23337",),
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
)

DEMO_ADVISORIES = (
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
    max_detail_requests = 2_000

    def __init__(
        self,
        osv_api_url: str,
        enable_external: bool = False,
        enable_demo: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.osv_api_url = osv_api_url
        self.enable_external = enable_external
        self.enable_demo = enable_demo
        self.transport = transport

    async def findings(self, components: list[Component]) -> list[Finding]:
        findings, _ = await self.analyze(components)
        return findings

    async def analyze(
        self, components: list[Component]
    ) -> tuple[list[Finding], dict[str, Any]]:
        offline_results = self._offline_findings(
            components,
            OFFLINE_ADVISORIES,
            source="offline-advisory-snapshot",
            evidence_kind=EvidenceKind.INFERRED,
        )
        demo_results = (
            self._offline_findings(
                components,
                DEMO_ADVISORIES,
                source="demonstration-intelligence",
                evidence_kind=EvidenceKind.DEMONSTRATION,
            )
            if self.enable_demo
            else []
        )
        results = offline_results + demo_results
        status: dict[str, Any] = {
            "provider": "OSV.dev",
            "enabled": self.enable_external,
            "status": "disabled" if not self.enable_external else "not_queried",
            "queried_components": 0,
            "returned_findings": 0,
            "demo_intelligence_enabled": self.enable_demo,
            "sources": {
                "live_osv": {
                    "enabled": self.enable_external,
                    "evidence_kind": "observed",
                },
                "offline_advisory_snapshot": {
                    "enabled": True,
                    "matches": len(offline_results),
                    "evidence_kind": "inferred",
                },
                "demonstration_intelligence": {
                    "enabled": self.enable_demo,
                    "matches": len(demo_results),
                    "evidence_kind": "demonstration",
                },
            },
        }
        queryable = [
            item for item in components if item.version not in {"unknown", "unresolved"}
        ]
        if self.enable_external and queryable:
            status["queried_components"] = len(queryable)
            try:
                external, query_status = await self._osv_findings(queryable)
                results.extend(external)
                status.update(query_status)
                total_failures = (
                    query_status["failed_queries"]
                    + query_status["failed_detail_requests"]
                )
                if total_failures == 0:
                    status["status"] = "available"
                elif query_status["failed_queries"] >= query_status["queried_components"]:
                    status["status"] = "unavailable"
                    status["detail"] = "Every bounded OSV query was rejected or unavailable."
                else:
                    status["status"] = "partial"
                status["returned_findings"] = len(external)
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                status["status"] = "unavailable"
                status["error_type"] = type(exc).__name__
                status["detail"] = str(exc)[:240]
        elif self.enable_external:
            status["status"] = "no_queryable_components"
        return self._deduplicate(results), status

    def _offline_findings(
        self,
        components: list[Component],
        advisories: tuple[Advisory, ...] = OFFLINE_ADVISORIES,
        *,
        source: str = "offline-advisory-snapshot",
        evidence_kind: EvidenceKind = EvidenceKind.INFERRED,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for component in components:
            for advisory in advisories:
                if component.ecosystem.lower() != advisory.ecosystem.lower():
                    continue
                if component.name.lower() != advisory.package.lower():
                    continue
                if advisory.affected_below and not version_less_than(
                    component.version, advisory.affected_below
                ):
                    continue
                findings.append(
                    self._from_advisory(component, advisory, source, evidence_kind)
                )
        return findings

    async def _osv_findings(
        self, components: list[Component]
    ) -> tuple[list[Finding], dict[str, int]]:
        unique: dict[tuple[str, str, str], Component] = {}
        for component in components:
            key = (component.ecosystem, component.name, component.version)
            unique.setdefault(key, component)
        query_components = list(unique.values())
        batch_results: list[tuple[Component, dict[str, Any]]] = []
        failed_queries = 0
        async with httpx.AsyncClient(timeout=15, transport=self.transport) as client:
            for index in range(0, len(query_components), 250):
                batch = query_components[index : index + 250]
                results, failed = await self._osv_batch(client, batch)
                failed_queries += failed
                batch_results.extend(results)
            details, failed_details, requested_details = await self._osv_details(
                client, batch_results
            )
        findings: list[Finding] = []
        for component, result in batch_results:
            findings.extend(self._osv_result(component, result, details))
        return findings, {
            "queried_components": len(query_components),
            "duplicate_queries_avoided": len(components) - len(query_components),
            "failed_queries": failed_queries,
            "detail_requests": requested_details,
            "failed_detail_requests": failed_details,
        }

    async def _osv_details(
        self,
        client: httpx.AsyncClient,
        results: list[tuple[Component, dict[str, Any]]],
    ) -> tuple[dict[str, dict[str, Any]], int, int]:
        embedded: dict[str, dict[str, Any]] = {}
        identifiers: set[str] = set()
        for _, result in results:
            vulnerabilities = result.get("vulns", [])
            if not isinstance(vulnerabilities, list):
                continue
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
                    continue
                identifier = str(vulnerability["id"])
                identifiers.add(identifier)
                if any(
                    field in vulnerability
                    for field in ("affected", "severity", "summary", "details", "aliases")
                ):
                    embedded[identifier] = vulnerability
        missing = sorted(identifiers - embedded.keys())
        bounded = missing[: self.max_detail_requests]
        limiter = CapacityLimiter(20)
        base_url = self.osv_api_url.split("/v1/querybatch", 1)[0]
        responses: list[tuple[str, dict[str, Any] | None]] = []

        async def fetch(identifier: str) -> None:
            async with limiter:
                try:
                    response = await client.get(
                        f"{base_url}/v1/vulns/{quote(identifier, safe='')}"
                    )
                    response.raise_for_status()
                    payload = response.json()
                    result = payload if isinstance(payload, dict) else None
                except (httpx.HTTPError, ValueError):
                    result = None
                responses.append((identifier, result))

        async with create_task_group() as tasks:
            for identifier in bounded:
                tasks.start_soon(fetch, identifier)
        failed = len(missing) - len(bounded)
        for identifier, payload in responses:
            if payload is None:
                failed += 1
            else:
                embedded[identifier] = payload
        return embedded, failed, len(missing)

    async def _osv_batch(
        self,
        client: httpx.AsyncClient,
        components: list[Component],
    ) -> tuple[list[tuple[Component, dict[str, Any]]], int]:
        queries = [self._osv_query(component) for component in components]
        try:
            response = await client.post(self.osv_api_url, json={"queries": queries})
            response.raise_for_status()
            payload = response.json()
            raw_results = payload.get("results", [])
            if not isinstance(raw_results, list):
                raise ValueError("OSV batch results were not a list")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in {400, 413, 422} and len(components) > 1:
                midpoint = len(components) // 2
                left, left_failed = await self._osv_batch(client, components[:midpoint])
                right, right_failed = await self._osv_batch(client, components[midpoint:])
                return [*left, *right], left_failed + right_failed
            return [], len(components)
        except (httpx.HTTPError, ValueError, KeyError):
            return [], len(components)

        results: list[tuple[Component, dict[str, Any]]] = []
        missing_results = max(0, len(components) - len(raw_results))
        pending: list[tuple[Component, dict[str, Any], str]] = []
        for component, result in zip(components, raw_results, strict=False):
            if not isinstance(result, dict):
                continue
            results.append((component, result))
            token = result.get("next_page_token")
            if token:
                pending.append((component, self._osv_query(component), str(token)))
        while pending:
            next_pending: list[tuple[Component, dict[str, Any], str]] = []
            page_queries = [dict(query, page_token=token) for _, query, token in pending]
            try:
                response = await client.post(
                    self.osv_api_url, json={"queries": page_queries}
                )
                response.raise_for_status()
                page_payload = response.json()
                page_results = page_payload.get("results", [])
                if not isinstance(page_results, list):
                    raise ValueError("OSV paginated results were not a list")
            except (httpx.HTTPError, ValueError, KeyError):
                return results, missing_results + len(pending)
            for (component, query, _), result in zip(
                pending, page_results, strict=False
            ):
                if not isinstance(result, dict):
                    continue
                results.append((component, result))
                token = result.get("next_page_token")
                if token:
                    next_pending.append((component, query, str(token)))
            pending = next_pending
        return results, missing_results

    @staticmethod
    def _osv_query(component: Component) -> dict[str, Any]:
        return {
            "package": {"name": component.name, "ecosystem": component.ecosystem},
            "version": component.version,
        }

    def _osv_result(
        self,
        component: Component,
        result: dict[str, Any],
        details: dict[str, dict[str, Any]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        vulnerabilities = result.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            return findings
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            vulnerability = details.get(str(vulnerability.get("id") or ""), vulnerability)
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
                aliases=tuple(str(item) for item in vulnerability.get("aliases", [])),
            )
            findings.append(
                self._from_advisory(
                    component, advisory, "OSV.dev", EvidenceKind.OBSERVED
                )
            )
        return findings

    @staticmethod
    def _from_advisory(
        component: Component,
        advisory: Advisory,
        source: str,
        evidence_kind: EvidenceKind,
    ) -> Finding:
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
                "aliases": list(advisory.aliases),
            },
            evidence=[
                Evidence(
                    kind=evidence_kind,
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
    labels = [
        str(vulnerability.get("database_specific", {}).get("severity", "")),
        *[
            str(item.get("ecosystem_specific", {}).get("severity", ""))
            for item in vulnerability.get("affected", [])
        ],
    ]
    normalized_labels = " ".join(labels).upper()
    if "CRITICAL" in normalized_labels:
        return Severity.CRITICAL
    if "HIGH" in normalized_labels:
        return Severity.HIGH
    if "MODERATE" in normalized_labels or "MEDIUM" in normalized_labels:
        return Severity.MEDIUM
    if "LOW" in normalized_labels:
        return Severity.LOW
    text = " ".join(
        str(item.get("score", "")) for item in vulnerability.get("severity", [])
    ).lower()
    if "critical" in text:
        return Severity.CRITICAL
    numeric = re.findall(r"(?:^|\s)(\d+(?:\.\d+)?)(?:\s|$)", text)
    score = max((float(item) for item in numeric), default=0.0)
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.MEDIUM
