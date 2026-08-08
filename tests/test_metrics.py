from pathlib import Path

from kimi.domain import RuntimeEvent, ScanJob, ScanReport, ScanStatus
from kimi.services.metrics import render_prometheus_text
from kimi.storage import SQLiteStore


def test_prometheus_metrics_render_empty_organization(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")

    text = render_prometheus_text(store, "tenant-empty")

    assert "# HELP kimi_scans_total" in text
    assert "# TYPE kimi_scans_total counter" in text
    assert 'kimi_scans_total{organization_id="tenant-empty"} 0' in text
    assert 'kimi_runtime_events_total{organization_id="tenant-empty"} 0' in text


def test_prometheus_metrics_reflect_persisted_evidence(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    organization_id = "tenant-a"

    scan = ScanReport(
        organization_id=organization_id,
        repository_name="checkout",
        repository_path=".",
        status=ScanStatus.COMPLETED,
    )
    store.save_scan(scan)

    job = ScanJob(
        organization_id=organization_id,
        repository_id="repo-checkout",
        repository_name="checkout",
        remote_full_name="acme/checkout",
        ref="main",
        trigger="manual",
        dedup_key="acme/checkout:main",
        status="queued",
    )
    store.enqueue_job(job)

    event = RuntimeEvent(
        organization_id=organization_id,
        repository_name="checkout",
        environment="production",
        event_type="manual_dashboard_probe",
        signals={"error_rate": 0.0},
    )
    store.save_runtime_event(event)

    text = render_prometheus_text(store, organization_id)

    assert 'kimi_scans_total{organization_id="tenant-a"} 1' in text
    assert 'kimi_scan_status{organization_id="tenant-a",status="completed"} 1' in text
    assert 'kimi_automation_jobs_by_status{organization_id="tenant-a",status="queued"} 1' in text
    assert 'kimi_runtime_events_total{organization_id="tenant-a"} 1' in text

    other_tenant_text = render_prometheus_text(store, "tenant-b")
    assert 'kimi_scans_total{organization_id="tenant-b"} 0' in other_tenant_text
