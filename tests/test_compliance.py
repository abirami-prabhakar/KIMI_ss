from kimi.domain import ArtifactRecord, Component, ScanReport
from kimi.services.compliance import ComplianceReporter


def artifact(kind: str, signed: bool = True) -> ArtifactRecord:
    return ArtifactRecord(
        organization_id="tenant-a",
        scan_id="scan-1",
        repository_name="demo",
        kind=kind,
        media_type="application/json",
        sha256="a" * 64 if kind == "cyclonedx" else "b" * 64,
        payload={},
        signature_status="signed" if signed else "unsigned",
    )


def test_compliance_report_distinguishes_evidence_from_certification() -> None:
    report = ScanReport(
        id="scan-1",
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=".",
        components=[
            Component(
                name="safe",
                version="1.0.0",
                ecosystem="npm",
                purl="pkg:npm/safe@1.0.0",
                manifest_path="package-lock.json",
                licenses=["MIT"],
                dependency_graph_complete=True,
                dependency_graph_source="package-lock.json",
            )
        ],
        sbom={"serialNumber": "urn:uuid:test"},
        spdx={"documentNamespace": "https://spdx.org/spdxdocs/test"},
    )
    published = [artifact("cyclonedx"), artifact("spdx")]

    compliance, executive = ComplianceReporter().generate(report, published)

    signature_control = next(
        item for item in compliance["controls"] if item["control_id"] == "OWASP-SCVS-2.4/2.5"
    )
    assert signature_control["status"] == "pass"
    assert "not certification" in compliance["disclaimer"]
    assert compliance["license_summary"]["with_declared_license"] == 1
    assert executive["scan_id"] == "scan-1"


def test_unsigned_sboms_fail_signature_control() -> None:
    report = ScanReport(
        id="scan-1",
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=".",
    )

    compliance, _ = ComplianceReporter().generate(
        report, [artifact("cyclonedx", False), artifact("spdx", False)]
    )

    control = next(
        item for item in compliance["controls"] if item["control_id"] == "OWASP-SCVS-2.4/2.5"
    )
    assert control["status"] == "fail"
