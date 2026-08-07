from __future__ import annotations

from collections import defaultdict

from kimi.domain import ScanReport
from kimi.storage import SQLiteStore


class OrganizationalKnowledgeService:
    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def graph(self, organization_id: str) -> dict:
        nodes: dict[str, dict] = {}
        links: set[tuple[str, str, str]] = set()
        for scan in self.store.list_scans(organization_id, 500):
            repo_id = f"repo:{scan.repository_name}"
            nodes[repo_id] = {"id": repo_id, "type": "repository", "label": scan.repository_name}
            for component in scan.components:
                component_id = f"component:{component.purl}"
                nodes[component_id] = {
                    "id": component_id,
                    "type": "component",
                    "label": f"{component.name} {component.version}",
                    "purl": component.purl,
                }
                links.add((repo_id, component_id, "USES"))
            for finding in scan.findings:
                finding_id = f"finding:{finding.advisory_id or finding.id}"
                nodes[finding_id] = {
                    "id": finding_id,
                    "type": "finding",
                    "label": finding.advisory_id or finding.title,
                    "severity": finding.severity.value,
                    "risk_score": finding.risk_score,
                }
                if finding.component_purl:
                    links.add((f"component:{finding.component_purl}", finding_id, "AFFECTED_BY"))
                else:
                    links.add((repo_id, finding_id, "HAS_FINDING"))
            for candidate in scan.candidates:
                candidate_id = f"candidate:{candidate.id}"
                nodes[candidate_id] = {
                    "id": candidate_id,
                    "type": "candidate",
                    "label": candidate.title,
                    "status": candidate.status.value,
                }
                related = next(
                    (item for item in scan.findings if item.id == candidate.finding_id), None
                )
                if related:
                    links.add(
                        (
                            f"finding:{related.advisory_id or related.id}",
                            candidate_id,
                            "REMEDIATED_BY",
                        )
                    )
        return {
            "nodes": list(nodes.values()),
            "links": [
                {"source": source, "target": target, "type": relationship}
                for source, target, relationship in sorted(links)
            ],
        }

    def blast_radius(self, organization_id: str) -> list[dict]:
        affected: dict[str, dict] = defaultdict(
            lambda: {"repositories": set(), "max_risk": 0.0, "findings": set()}
        )
        for scan in self.store.list_scans(organization_id, 500):
            for finding in scan.findings:
                if not finding.component_purl:
                    continue
                item = affected[finding.component_purl]
                item["repositories"].add(scan.repository_name)
                item["max_risk"] = max(item["max_risk"], finding.risk_score)
                item["findings"].add(finding.advisory_id or finding.id)
        return sorted(
            [
                {
                    "component_purl": purl,
                    "repository_count": len(data["repositories"]),
                    "repositories": sorted(data["repositories"]),
                    "max_risk": data["max_risk"],
                    "finding_ids": sorted(data["findings"]),
                }
                for purl, data in affected.items()
            ],
            key=lambda item: (item["repository_count"], item["max_risk"]),
            reverse=True,
        )

    @staticmethod
    def repository_summary(report: ScanReport) -> dict:
        return {
            "id": report.id,
            "repository_name": report.repository_name,
            "status": report.status.value,
            "component_count": len(report.components),
            "finding_count": len(report.findings),
            "critical_count": sum(item.severity.value == "critical" for item in report.findings),
            "high_count": sum(item.severity.value == "high" for item in report.findings),
            "maximum_risk": max((item.risk_score for item in report.findings), default=0),
            "completed_at": report.completed_at,
        }
