from __future__ import annotations

from kimi.storage import SQLiteStore

_HELP_TYPE = {
    "kimi_scans_total": ("counter", "Total persisted scans for the organization."),
    "kimi_scan_status": ("gauge", "Scans currently in a given status, labeled by status."),
    "kimi_findings_by_severity": (
        "gauge",
        "Findings from the most recent scan per repository, labeled by severity.",
    ),
    "kimi_automation_jobs_by_status": (
        "gauge",
        "Durable automation jobs currently in a given status, labeled by status.",
    ),
    "kimi_deployments_by_status": (
        "gauge",
        "Deployment records currently in a given status, labeled by status.",
    ),
    "kimi_runtime_events_total": ("counter", "Total persisted runtime observation events."),
    "kimi_artifacts_total": ("counter", "Total published immutable artifacts."),
}


def render_prometheus_text(store: SQLiteStore, organization_id: str) -> str:
    """Renders a bounded Prometheus text-exposition snapshot from stored evidence.

    This is a scrape target for an operator-run Prometheus, not a push integration;
    KIMI does not run its own time-series database.
    """
    scans = store.list_scans(organization_id, 500)
    jobs = store.list_jobs(organization_id, 500)
    deployments = store.list_deployments(organization_id, 500)
    runtime_events = store.list_runtime_events(organization_id, 500)
    artifacts = store.list_artifacts(organization_id, None, 500)

    lines: list[str] = []

    def emit(name: str) -> None:
        kind, help_text = _HELP_TYPE[name]
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")

    emit("kimi_scans_total")
    lines.append(f'kimi_scans_total{{organization_id="{organization_id}"}} {len(scans)}')

    status_counts: dict[str, int] = {}
    for scan in scans:
        status_counts[scan.status.value] = status_counts.get(scan.status.value, 0) + 1
    emit("kimi_scan_status")
    for status, count in sorted(status_counts.items()):
        lines.append(
            f'kimi_scan_status{{organization_id="{organization_id}",status="{status}"}} {count}'
        )

    latest_by_repository: dict[str, object] = {}
    for scan in scans:
        current = latest_by_repository.get(scan.repository_name)
        if current is None or scan.started_at > current.started_at:  # type: ignore[attr-defined]
            latest_by_repository[scan.repository_name] = scan
    severity_counts: dict[str, int] = {}
    for scan in latest_by_repository.values():
        for finding in scan.findings:  # type: ignore[attr-defined]
            severity_counts[finding.severity.value] = (
                severity_counts.get(finding.severity.value, 0) + 1
            )
    emit("kimi_findings_by_severity")
    for severity, count in sorted(severity_counts.items()):
        lines.append(
            f'kimi_findings_by_severity{{organization_id="{organization_id}",'
            f'severity="{severity}"}} {count}'
        )

    job_status_counts: dict[str, int] = {}
    for job in jobs:
        job_status_counts[job.status] = job_status_counts.get(job.status, 0) + 1
    emit("kimi_automation_jobs_by_status")
    for status, count in sorted(job_status_counts.items()):
        lines.append(
            f'kimi_automation_jobs_by_status{{organization_id="{organization_id}",'
            f'status="{status}"}} {count}'
        )

    deployment_status_counts: dict[str, int] = {}
    for deployment in deployments:
        deployment_status_counts[deployment.status] = (
            deployment_status_counts.get(deployment.status, 0) + 1
        )
    emit("kimi_deployments_by_status")
    for status, count in sorted(deployment_status_counts.items()):
        lines.append(
            f'kimi_deployments_by_status{{organization_id="{organization_id}",'
            f'status="{status}"}} {count}'
        )

    emit("kimi_runtime_events_total")
    lines.append(
        f'kimi_runtime_events_total{{organization_id="{organization_id}"}} {len(runtime_events)}'
    )

    emit("kimi_artifacts_total")
    lines.append(f'kimi_artifacts_total{{organization_id="{organization_id}"}} {len(artifacts)}')

    return "\n".join(lines) + "\n"
