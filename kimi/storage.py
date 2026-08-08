from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any

from kimi.domain import (
    AgentRun,
    ApprovalRecord,
    ArtifactRecord,
    AuditEvent,
    DeploymentRecord,
    JobStatus,
    LearningOutcome,
    ReleaseRecord,
    RepositoryRegistration,
    RuntimeEvent,
    ScanJob,
    ScanReport,
    ScanStatus,
    ThreatGraphEdge,
    ThreatGraphNode,
)


class SQLiteStore:
    """Small authoritative store with tenant-scoped reads and JSON evidence retention."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    repository_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS scans_org_created
                    ON scans(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    organization_id TEXT NOT NULL,
                    candidate_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_org_created
                    ON audit_events(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS runtime_events (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    repository_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS runtime_org_created
                    ON runtime_events(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS repository_registrations (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    next_scan_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    UNIQUE(organization_id, provider, external_id)
                );
                CREATE INDEX IF NOT EXISTS registrations_org_next
                    ON repository_registrations(organization_id, next_scan_at);

                CREATE TABLE IF NOT EXISTS scan_jobs (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    dedup_key TEXT NOT NULL UNIQUE,
                    scheduled_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS jobs_org_created
                    ON scan_jobs(organization_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS jobs_status_scheduled
                    ON scan_jobs(status, scheduled_at);

                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    delivery_id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS releases (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS releases_org_created
                    ON releases(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS deployments (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS deployments_org_created
                    ON deployments(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    UNIQUE(organization_id, scan_id, kind, sha256)
                );
                CREATE INDEX IF NOT EXISTS artifacts_org_created
                    ON artifacts(organization_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS threat_nodes (
                    organization_id TEXT NOT NULL,
                    node_key TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY(organization_id, node_key)
                );
                CREATE INDEX IF NOT EXISTS threat_nodes_org_type
                    ON threat_nodes(organization_id, node_type, last_seen DESC);

                CREATE TABLE IF NOT EXISTS threat_edges (
                    organization_id TEXT NOT NULL,
                    source_key TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    relationship TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY(organization_id, source_key, target_key, relationship)
                );
                CREATE INDEX IF NOT EXISTS threat_edges_org_seen
                    ON threat_edges(organization_id, last_seen DESC);

                CREATE TABLE IF NOT EXISTS learning_outcomes (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    component_purl TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    result TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS learning_outcomes_org_component
                    ON learning_outcomes(
                        organization_id, component_purl, strategy, occurred_at DESC
                    );

                CREATE TABLE IF NOT EXISTS agent_runs (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS agent_runs_org_created
                    ON agent_runs(organization_id, created_at DESC);
                """
            )

    def save_scan(self, report: ScanReport) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scans(id, organization_id, repository_name, status, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    payload=excluded.payload
                """,
                (
                    report.id,
                    report.organization_id,
                    report.repository_name,
                    report.status.value,
                    report.started_at.isoformat(),
                    report.model_dump_json(),
                ),
            )

    def get_scan(self, scan_id: str, organization_id: str) -> ScanReport | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM scans WHERE id=? AND organization_id=?",
                (scan_id, organization_id),
            ).fetchone()
        return ScanReport.model_validate_json(row["payload"]) if row else None

    def list_scans(self, organization_id: str, limit: int = 100) -> list[ScanReport]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM scans WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [ScanReport.model_validate_json(row["payload"]) for row in rows]

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO approvals
                (id, scan_id, organization_id, candidate_id, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    approval.id,
                    approval.scan_id,
                    approval.organization_id,
                    approval.candidate_id,
                    approval.created_at.isoformat(),
                    approval.model_dump_json(),
                ),
            )

    def save_release(self, release: ReleaseRecord) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO releases
                (id, organization_id, status, created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload""",
                (
                    release.id,
                    release.organization_id,
                    release.status,
                    release.created_at.isoformat(),
                    release.updated_at.isoformat(),
                    release.model_dump_json(),
                ),
            )

    def get_release(self, release_id: str, organization_id: str) -> ReleaseRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM releases WHERE id=? AND organization_id=?",
                (release_id, organization_id),
            ).fetchone()
        return ReleaseRecord.model_validate_json(row["payload"]) if row else None

    def list_releases(self, organization_id: str, limit: int = 100) -> list[ReleaseRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM releases WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [ReleaseRecord.model_validate_json(row["payload"]) for row in rows]

    def save_deployment(self, deployment: DeploymentRecord) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO deployments
                (id, organization_id, status, created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload""",
                (
                    deployment.id,
                    deployment.organization_id,
                    deployment.status,
                    deployment.created_at.isoformat(),
                    deployment.updated_at.isoformat(),
                    deployment.model_dump_json(),
                ),
            )

    def get_deployment(
        self, deployment_id: str, organization_id: str
    ) -> DeploymentRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM deployments WHERE id=? AND organization_id=?",
                (deployment_id, organization_id),
            ).fetchone()
        return DeploymentRecord.model_validate_json(row["payload"]) if row else None

    def list_deployments(
        self, organization_id: str, limit: int = 100
    ) -> list[DeploymentRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM deployments WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [DeploymentRecord.model_validate_json(row["payload"]) for row in rows]

    def publish_artifact(self, artifact: ArtifactRecord) -> ArtifactRecord:
        """Insert immutable content or return the existing identical publication."""
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                """SELECT payload FROM artifacts
                WHERE organization_id=? AND scan_id=? AND kind=? AND sha256=?""",
                (
                    artifact.organization_id,
                    artifact.scan_id,
                    artifact.kind,
                    artifact.sha256,
                ),
            ).fetchone()
            if existing:
                return ArtifactRecord.model_validate_json(existing["payload"])
            connection.execute(
                """INSERT INTO artifacts
                (id, organization_id, scan_id, kind, sha256, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    artifact.id,
                    artifact.organization_id,
                    artifact.scan_id,
                    artifact.kind,
                    artifact.sha256,
                    artifact.created_at.isoformat(),
                    artifact.model_dump_json(),
                ),
            )
        return artifact

    def get_artifact(
        self, artifact_id: str, organization_id: str
    ) -> ArtifactRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM artifacts WHERE id=? AND organization_id=?",
                (artifact_id, organization_id),
            ).fetchone()
        return ArtifactRecord.model_validate_json(row["payload"]) if row else None

    def list_artifacts(
        self, organization_id: str, scan_id: str | None = None, limit: int = 100
    ) -> list[ArtifactRecord]:
        with self._connect() as connection:
            if scan_id:
                rows = connection.execute(
                    """SELECT payload FROM artifacts
                    WHERE organization_id=? AND scan_id=?
                    ORDER BY created_at DESC LIMIT ?""",
                    (organization_id, scan_id, min(max(limit, 1), 500)),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT payload FROM artifacts WHERE organization_id=?
                    ORDER BY created_at DESC LIMIT ?""",
                    (organization_id, min(max(limit, 1), 500)),
                ).fetchall()
        return [ArtifactRecord.model_validate_json(row["payload"]) for row in rows]

    def upsert_threat_node(self, node: ThreatGraphNode) -> ThreatGraphNode:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM threat_nodes WHERE organization_id=? AND node_key=?",
                (node.organization_id, node.key),
            ).fetchone()
            if row:
                existing = ThreatGraphNode.model_validate_json(row["payload"])
                node.first_seen = existing.first_seen
                node.observation_count = existing.observation_count + 1
                node.provenance = self._merge_provenance(existing.provenance, node.provenance)
                node.properties = {**existing.properties, **node.properties}
            connection.execute(
                """INSERT INTO threat_nodes
                (organization_id, node_key, node_type, first_seen, last_seen, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(organization_id, node_key) DO UPDATE SET
                    node_type=excluded.node_type,
                    last_seen=excluded.last_seen,
                    payload=excluded.payload""",
                (
                    node.organization_id,
                    node.key,
                    node.type,
                    node.first_seen.isoformat(),
                    node.last_seen.isoformat(),
                    node.model_dump_json(),
                ),
            )
        return node

    def upsert_threat_edge(self, edge: ThreatGraphEdge) -> ThreatGraphEdge:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                """SELECT payload FROM threat_edges
                WHERE organization_id=? AND source_key=? AND target_key=? AND relationship=?""",
                (edge.organization_id, edge.source, edge.target, edge.relationship),
            ).fetchone()
            if row:
                existing = ThreatGraphEdge.model_validate_json(row["payload"])
                edge.first_seen = existing.first_seen
                edge.observation_count = existing.observation_count + 1
                edge.provenance = self._merge_provenance(existing.provenance, edge.provenance)
                edge.properties = {**existing.properties, **edge.properties}
            connection.execute(
                """INSERT INTO threat_edges
                (organization_id, source_key, target_key, relationship,
                 first_seen, last_seen, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(organization_id, source_key, target_key, relationship) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    payload=excluded.payload""",
                (
                    edge.organization_id,
                    edge.source,
                    edge.target,
                    edge.relationship,
                    edge.first_seen.isoformat(),
                    edge.last_seen.isoformat(),
                    edge.model_dump_json(),
                ),
            )
        return edge

    def threat_graph(
        self, organization_id: str, node_type: str | None = None, limit: int = 5000
    ) -> dict[str, Any]:
        bounded = min(max(limit, 1), 10_000)
        with self._connect() as connection:
            if node_type:
                node_rows = connection.execute(
                    """SELECT payload FROM threat_nodes
                    WHERE organization_id=? AND node_type=?
                    ORDER BY last_seen DESC LIMIT ?""",
                    (organization_id, node_type, bounded),
                ).fetchall()
            else:
                node_rows = connection.execute(
                    """SELECT payload FROM threat_nodes WHERE organization_id=?
                    ORDER BY last_seen DESC LIMIT ?""",
                    (organization_id, bounded),
                ).fetchall()
            nodes = [ThreatGraphNode.model_validate_json(row["payload"]) for row in node_rows]
            keys = {node.key for node in nodes}
            edge_rows = connection.execute(
                """SELECT payload FROM threat_edges WHERE organization_id=?
                ORDER BY last_seen DESC LIMIT ?""",
                (organization_id, bounded),
            ).fetchall()
        edges = [ThreatGraphEdge.model_validate_json(row["payload"]) for row in edge_rows]
        if node_type:
            edges = [edge for edge in edges if edge.source in keys or edge.target in keys]
        return {"nodes": nodes, "edges": edges, "temporal": True, "persistent": True}

    def save_learning_outcome(self, outcome: LearningOutcome) -> LearningOutcome:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO learning_outcomes
                (id, organization_id, component_purl, strategy, result, occurred_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    outcome.id,
                    outcome.organization_id,
                    outcome.component_purl,
                    outcome.strategy,
                    outcome.result,
                    outcome.occurred_at.isoformat(),
                    outcome.model_dump_json(),
                ),
            )
        return outcome

    def list_learning_outcomes(
        self,
        organization_id: str,
        component_purl: str | None = None,
        limit: int = 1000,
    ) -> list[LearningOutcome]:
        bounded = min(max(limit, 1), 5000)
        with self._connect() as connection:
            if component_purl:
                rows = connection.execute(
                    """SELECT payload FROM learning_outcomes
                    WHERE organization_id=? AND component_purl=?
                    ORDER BY occurred_at DESC LIMIT ?""",
                    (organization_id, component_purl, bounded),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT payload FROM learning_outcomes WHERE organization_id=?
                    ORDER BY occurred_at DESC LIMIT ?""",
                    (organization_id, bounded),
                ).fetchall()
        return [LearningOutcome.model_validate_json(row["payload"]) for row in rows]

    def save_agent_run(self, run: AgentRun) -> AgentRun:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO agent_runs
                (id, organization_id, scan_id, status, created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload""",
                (
                    run.id,
                    run.organization_id,
                    run.scan_id,
                    run.status,
                    run.created_at.isoformat(),
                    run.updated_at.isoformat(),
                    run.model_dump_json(),
                ),
            )
        return run

    def get_agent_run(self, run_id: str, organization_id: str) -> AgentRun | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM agent_runs WHERE id=? AND organization_id=?",
                (run_id, organization_id),
            ).fetchone()
        return AgentRun.model_validate_json(row["payload"]) if row else None

    def list_agent_runs(
        self, organization_id: str, limit: int = 100
    ) -> list[AgentRun]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM agent_runs WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [AgentRun.model_validate_json(row["payload"]) for row in rows]

    @staticmethod
    def _merge_provenance(
        existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for item in [*existing, *incoming]:
            key = f"{item.get('scan_id')}:{item.get('source')}:{item.get('evidence_kind')}"
            merged[key] = item
        return list(merged.values())[-100:]

    def prior_candidate_outcomes(
        self, organization_id: str, component_purl: str
    ) -> list[dict[str, Any]]:
        outcomes: list[dict[str, Any]] = []
        for scan in self.list_scans(organization_id, 500):
            finding_ids = {
                finding.id for finding in scan.findings if finding.component_purl == component_purl
            }
            for candidate in scan.candidates:
                if candidate.finding_id in finding_ids:
                    outcomes.append(
                        {
                            "repository": scan.repository_name,
                            "strategy": candidate.strategy,
                            "target_version": candidate.target_version,
                            "status": candidate.status.value,
                            "overall_score": candidate.overall_score,
                        }
                    )
        return outcomes

    def prior_candidate_outcomes_bulk(
        self, organization_id: str, component_purls: set[str]
    ) -> dict[str, list[dict[str, Any]]]:
        outcomes: dict[str, list[dict[str, Any]]] = {
            purl: [] for purl in component_purls
        }
        for scan in self.list_scans(organization_id, 500):
            finding_purls = {
                finding.id: finding.component_purl
                for finding in scan.findings
                if finding.component_purl in component_purls
            }
            for candidate in scan.candidates:
                purl = finding_purls.get(candidate.finding_id)
                if purl:
                    outcomes[purl].append(
                        {
                            "repository": scan.repository_name,
                            "strategy": candidate.strategy,
                            "target_version": candidate.target_version,
                            "status": candidate.status.value,
                            "overall_score": candidate.overall_score,
                        }
                    )
        return outcomes

    def recover_running_scans(self) -> int:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM scans WHERE status=?", ("running",)
            ).fetchall()
        reports = [ScanReport.model_validate_json(row["payload"]) for row in rows]
        for report in reports:
            report.status = ScanStatus.FAILED
            report.completed_at = datetime.now(UTC)
            report.errors.append("Scan was interrupted by a control-plane restart")
            self.save_scan(report)
        return len(reports)

    def audit(self, event: AuditEvent) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO audit_events
                (id, organization_id, action, resource_id, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    event.id,
                    event.organization_id,
                    event.action,
                    event.resource_id,
                    event.created_at.isoformat(),
                    event.model_dump_json(),
                ),
            )

    def list_audit(self, organization_id: str, limit: int = 100) -> list[AuditEvent]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM audit_events WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [AuditEvent.model_validate_json(row["payload"]) for row in rows]

    def save_runtime_event(self, event: RuntimeEvent) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """INSERT INTO runtime_events
                (id, organization_id, repository_name, event_type, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    event.id,
                    event.organization_id,
                    event.repository_name,
                    event.event_type,
                    event.observed_at.isoformat(),
                    event.model_dump_json(),
                ),
            )

    def list_runtime_events(self, organization_id: str, limit: int = 100) -> list[RuntimeEvent]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM runtime_events WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [RuntimeEvent.model_validate_json(row["payload"]) for row in rows]

    def save_registration(
        self, registration: RepositoryRegistration
    ) -> RepositoryRegistration:
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                """SELECT id FROM repository_registrations
                WHERE organization_id=? AND provider=? AND external_id=?""",
                (
                    registration.organization_id,
                    registration.provider,
                    registration.external_id,
                ),
            ).fetchone()
            if existing:
                registration.id = existing["id"]
            connection.execute(
                """INSERT INTO repository_registrations
                (id, organization_id, provider, external_id, full_name,
                 next_scan_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(organization_id, provider, external_id) DO UPDATE SET
                    full_name=excluded.full_name,
                    next_scan_at=excluded.next_scan_at,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload""",
                (
                    registration.id,
                    registration.organization_id,
                    registration.provider,
                    registration.external_id,
                    registration.full_name,
                    registration.next_scan_at.isoformat(),
                    registration.updated_at.isoformat(),
                    registration.model_dump_json(),
                ),
            )
        return registration

    def get_registration(
        self, registration_id: str, organization_id: str
    ) -> RepositoryRegistration | None:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT payload FROM repository_registrations
                WHERE id=? AND organization_id=?""",
                (registration_id, organization_id),
            ).fetchone()
        return RepositoryRegistration.model_validate_json(row["payload"]) if row else None

    def list_registrations(
        self, organization_id: str, limit: int = 500
    ) -> list[RepositoryRegistration]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM repository_registrations
                WHERE organization_id=? ORDER BY full_name LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [RepositoryRegistration.model_validate_json(row["payload"]) for row in rows]

    def due_registrations(self, limit: int = 100) -> list[RepositoryRegistration]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM repository_registrations
                WHERE next_scan_at<=? ORDER BY next_scan_at LIMIT ?""",
                (datetime.now(UTC).isoformat(), min(max(limit, 1), 500)),
            ).fetchall()
        return [RepositoryRegistration.model_validate_json(row["payload"]) for row in rows]

    def enqueue_job(self, job: ScanJob) -> tuple[ScanJob, bool]:
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                "SELECT payload FROM scan_jobs WHERE dedup_key=?",
                (job.dedup_key,),
            ).fetchone()
            if existing:
                return ScanJob.model_validate_json(existing["payload"]), False
            connection.execute(
                """INSERT INTO scan_jobs
                (id, organization_id, status, dedup_key, scheduled_at,
                 created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    job.id,
                    job.organization_id,
                    job.status.value,
                    job.dedup_key,
                    job.scheduled_at.isoformat(),
                    job.created_at.isoformat(),
                    job.updated_at.isoformat(),
                    job.model_dump_json(),
                ),
            )
        return job, True

    def save_job(self, job: ScanJob) -> None:
        job.updated_at = datetime.now(UTC)
        with self._lock, self._connect() as connection:
            connection.execute(
                """UPDATE scan_jobs SET status=?, scheduled_at=?, updated_at=?, payload=?
                WHERE id=? AND organization_id=?""",
                (
                    job.status.value,
                    job.scheduled_at.isoformat(),
                    job.updated_at.isoformat(),
                    job.model_dump_json(),
                    job.id,
                    job.organization_id,
                ),
            )

    def claim_next_job(self, organization_id: str | None = None) -> ScanJob | None:
        now = datetime.now(UTC)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if organization_id:
                row = connection.execute(
                    """SELECT payload FROM scan_jobs
                    WHERE status=? AND scheduled_at<=? AND organization_id=?
                    ORDER BY scheduled_at, created_at LIMIT 1""",
                    (JobStatus.QUEUED.value, now.isoformat(), organization_id),
                ).fetchone()
            else:
                row = connection.execute(
                    """SELECT payload FROM scan_jobs
                    WHERE status=? AND scheduled_at<=?
                    ORDER BY scheduled_at, created_at LIMIT 1""",
                    (JobStatus.QUEUED.value, now.isoformat()),
                ).fetchone()
            if row is None:
                return None
            job = ScanJob.model_validate_json(row["payload"])
            job.status = JobStatus.RUNNING
            job.attempts += 1
            job.updated_at = now
            connection.execute(
                """UPDATE scan_jobs SET status=?, updated_at=?, payload=? WHERE id=?""",
                (
                    job.status.value,
                    now.isoformat(),
                    job.model_dump_json(),
                    job.id,
                ),
            )
        return job

    def claim_job(self, job_id: str, organization_id: str) -> ScanJob | None:
        """Atomically claim one queued job without consuming unrelated queue work."""
        now = datetime.now(UTC)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT payload FROM scan_jobs
                WHERE id=? AND organization_id=? AND status=? AND scheduled_at<=?""",
                (job_id, organization_id, JobStatus.QUEUED.value, now.isoformat()),
            ).fetchone()
            if row is None:
                return None
            job = ScanJob.model_validate_json(row["payload"])
            job.status = JobStatus.RUNNING
            job.attempts += 1
            job.updated_at = now
            connection.execute(
                """UPDATE scan_jobs SET status=?, updated_at=?, payload=? WHERE id=?""",
                (job.status.value, now.isoformat(), job.model_dump_json(), job.id),
            )
        return job

    def get_job(self, job_id: str, organization_id: str) -> ScanJob | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM scan_jobs WHERE id=? AND organization_id=?",
                (job_id, organization_id),
            ).fetchone()
        return ScanJob.model_validate_json(row["payload"]) if row else None

    def list_jobs(self, organization_id: str, limit: int = 100) -> list[ScanJob]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload FROM scan_jobs WHERE organization_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (organization_id, min(max(limit, 1), 500)),
            ).fetchall()
        return [ScanJob.model_validate_json(row["payload"]) for row in rows]

    def recover_running_jobs(self) -> int:
        recovered = 0
        for organization_id in self._organizations_with_running_jobs():
            for job in self.list_jobs(organization_id, 500):
                if job.status is JobStatus.RUNNING:
                    job.status = JobStatus.QUEUED
                    job.error = "Recovered after worker restart"
                    self.save_job(job)
                    recovered += 1
        return recovered

    def _organizations_with_running_jobs(self) -> list[str]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT DISTINCT organization_id FROM scan_jobs WHERE status=?",
                (JobStatus.RUNNING.value,),
            ).fetchall()
        return [str(row["organization_id"]) for row in rows]

    def record_webhook_delivery(
        self,
        delivery_id: str,
        organization_id: str,
        event_type: str,
        payload_sha256: str,
    ) -> bool:
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO webhook_deliveries
                (delivery_id, organization_id, event_type, payload_sha256, received_at)
                VALUES (?, ?, ?, ?, ?)""",
                (
                    delivery_id,
                    organization_id,
                    event_type,
                    payload_sha256,
                    datetime.now(UTC).isoformat(),
                ),
            )
        return cursor.rowcount == 1
