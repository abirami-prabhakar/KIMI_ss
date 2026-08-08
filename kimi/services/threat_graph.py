from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from kimi.domain import ScanReport, ThreatGraphEdge, ThreatGraphNode
from kimi.storage import SQLiteStore


class ThreatIntelligenceGraph:
    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def ingest(self, report: ScanReport) -> dict[str, int | bool]:
        now = datetime.now(UTC)
        provenance = {
            "scan_id": report.id,
            "source": "kimi-scan-workflow",
            "evidence_kind": "observed",
            "observed_at": now.isoformat(),
        }
        nodes: dict[str, ThreatGraphNode] = {}
        edges: dict[tuple[str, str, str], ThreatGraphEdge] = {}

        def node(key: str, node_type: str, label: str, properties: dict[str, Any]) -> None:
            nodes[key] = ThreatGraphNode(
                organization_id=report.organization_id,
                key=key,
                type=node_type,
                label=label,
                properties=properties,
                provenance=[provenance],
                first_seen=now,
                last_seen=now,
            )

        def edge(
            source: str,
            target: str,
            relationship: str,
            properties: dict[str, Any] | None = None,
            source_name: str = "kimi-scan-workflow",
            evidence_kind: str = "observed",
        ) -> None:
            edge_provenance = {
                **provenance,
                "source": source_name,
                "evidence_kind": evidence_kind,
            }
            edges[(source, target, relationship)] = ThreatGraphEdge(
                organization_id=report.organization_id,
                source=source,
                target=target,
                relationship=relationship,
                properties=properties or {},
                provenance=[edge_provenance],
                first_seen=now,
                last_seen=now,
            )

        organization_key = f"organization:{report.organization_id}"
        repository_key = f"repository:{report.repository_name}"
        node(organization_key, "organization", report.organization_id, {})
        node(
            repository_key,
            "repository",
            report.repository_name,
            {"commit_sha": report.commit_sha, "scan_id": report.id},
        )
        edge(organization_key, repository_key, "OWNS")

        for component in report.components:
            package_key = f"package:{component.ecosystem.lower()}:{component.name.lower()}"
            version_key = f"component:{component.purl}"
            node(
                package_key,
                "package",
                component.name,
                {"ecosystem": component.ecosystem},
            )
            node(
                version_key,
                "component_version",
                f"{component.name} {component.version}",
                {
                    "purl": component.purl,
                    "version": component.version,
                    "licenses": component.licenses,
                    "hashes": component.hashes,
                },
            )
            edge(package_key, version_key, "HAS_VERSION")
            edge(
                repository_key,
                version_key,
                "USES",
                {"direct": component.direct, "manifest": component.manifest_path},
            )
            for dependency in component.dependencies:
                if any(item.purl == dependency for item in report.components):
                    edge(version_key, f"component:{dependency}", "DEPENDS_ON")

        for finding in report.findings:
            finding_key = f"finding:{finding.advisory_id or finding.id}"
            node(
                finding_key,
                "advisory",
                finding.advisory_id or finding.title,
                {
                    "category": finding.category,
                    "severity": finding.severity.value,
                    "risk_score": finding.risk_score,
                    "reachability": finding.reachability.value,
                },
            )
            affected = (
                f"component:{finding.component_purl}"
                if finding.component_purl
                else repository_key
            )
            edge(
                affected,
                finding_key,
                "AFFECTED_BY",
                {"risk_score": finding.risk_score},
                finding.evidence[0].source if finding.evidence else "kimi-analysis",
                finding.evidence[0].kind.value if finding.evidence else "inferred",
            )
            aliases = finding.factors.get("aliases", [])
            identifiers = [finding.advisory_id, *(aliases if isinstance(aliases, list) else [])]
            cve_keys: list[str] = []
            for cve in identifiers:
                if not str(cve).upper().startswith("CVE-"):
                    continue
                cve_key = f"cve:{str(cve).upper()}"
                cve_keys.append(cve_key)
                node(cve_key, "cve", str(cve).upper(), {})
                if cve_key != finding_key:
                    edge(finding_key, cve_key, "ALIASES")
            if finding.factors.get("cisa_kev"):
                kev_key = "threat-source:cisa-kev"
                node(kev_key, "threat_source", "CISA Known Exploited Vulnerabilities", {})
                for source_key in cve_keys or [finding_key]:
                    edge(source_key, kev_key, "LISTED_IN")

        for candidate in report.candidates:
            if not candidate.replacement_package:
                continue
            alternative_key = f"package:alternative:{candidate.replacement_package.lower()}"
            node(
                alternative_key,
                "package",
                candidate.replacement_package,
                {"recommendation_only": True},
            )
            finding = next(
                (item for item in report.findings if item.id == candidate.finding_id), None
            )
            if finding and finding.component_purl:
                edge(
                    f"component:{finding.component_purl}",
                    alternative_key,
                    "RECOMMENDED_ALTERNATIVE",
                    {"candidate_id": candidate.id, "status": candidate.status.value},
                    "kimi-remediation-engine",
                    "recommended",
                )

        for item in nodes.values():
            self.store.upsert_threat_node(item)
        for item in edges.values():
            self.store.upsert_threat_edge(item)
        return {"nodes_ingested": len(nodes), "edges_ingested": len(edges), "persistent": True}

    def graph(
        self, organization_id: str, node_type: str | None = None, limit: int = 5000
    ) -> dict[str, Any]:
        return self.store.threat_graph(organization_id, node_type, limit)
