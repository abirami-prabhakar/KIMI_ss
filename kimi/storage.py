from __future__ import annotations

import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any

from kimi.domain import ApprovalRecord, AuditEvent, RuntimeEvent, ScanReport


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
