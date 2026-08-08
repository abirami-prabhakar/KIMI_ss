from dataclasses import replace
from pathlib import Path

from kimi.capabilities import (
    CAPABILITIES,
    CapabilityAvailability,
    CapabilityEvidence,
    CapabilityStatus,
    capability_report,
)
from kimi.config import Settings


def settings(tmp_path: Path) -> Settings:
    return Settings(
        workspace_root=tmp_path,
        database_path=tmp_path / "kimi.db",
        allow_local_execution=False,
        osv_api_url="https://api.osv.dev/v1/querybatch",
        monte_carlo_runs=100,
        cors_origins=("http://localhost:5173",),
        enable_external_intel=False,
        enable_demo_intel=False,
        enable_registry_intel=False,
    )


def test_capability_registry_has_unique_truthful_entries() -> None:
    identifiers = [item.id for item in CAPABILITIES]
    assert len(identifiers) == len(set(identifiers))

    for capability in CAPABILITIES:
        assert capability.summary
        assert capability.limitation
        if capability.status == CapabilityStatus.WORKING:
            assert capability.evidence != CapabilityEvidence.NONE
            assert capability.availability != CapabilityAvailability.NOT_AVAILABLE
        if capability.status == CapabilityStatus.MISSING:
            assert capability.evidence == CapabilityEvidence.NONE
            assert capability.availability == CapabilityAvailability.NOT_AVAILABLE
        if capability.status == CapabilityStatus.MODELED:
            assert capability.evidence in {
                CapabilityEvidence.MODELED,
                CapabilityEvidence.SIMULATED,
            }


def test_capability_report_derives_groups_and_configuration(tmp_path: Path) -> None:
    disabled = settings(tmp_path)
    report = capability_report(disabled)

    assert sum(report["counts"].values()) == len(CAPABILITIES)
    assert set(report["implemented"]).isdisjoint(report["missing"])
    osv = next(
        item
        for item in report["features"]
        if item["id"] == "live_osv_vulnerability_intelligence"
    )
    assert osv["configured"] is False

    enabled = replace(disabled, enable_external_intel=True)
    enabled_report = capability_report(enabled)
    enabled_osv = next(
        item
        for item in enabled_report["features"]
        if item["id"] == "live_osv_vulnerability_intelligence"
    )
    assert enabled_osv["configured"] is True


def test_demo_data_is_explicit_and_disabled_by_default(tmp_path: Path) -> None:
    report = capability_report(settings(tmp_path))
    assert report["demo_data"] == {
        "enabled": False,
        "default": False,
        "evidence_kind": "demonstration",
    }
