from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from kimi.domain import ArtifactRecord, ScanReport


class ComplianceReporter:
    """Maps observed scan evidence to selected SSDF and SCVS controls.

    This is an evidence assessment, not a certification or legal conclusion.
    """

    def generate(
        self, report: ScanReport, published_artifacts: list[ArtifactRecord]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        by_kind = {artifact.kind: artifact for artifact in published_artifacts}
        sboms_present = all(kind in by_kind for kind in ("cyclonedx", "spdx"))
        sboms_signed = sboms_present and all(
            by_kind[kind].signature_status == "signed"
            for kind in ("cyclonedx", "spdx")
        )
        complete_graph = bool(report.components) and all(
            component.dependency_graph_complete for component in report.components
        )
        known_licenses = sum(bool(component.licenses) for component in report.components)
        validations = report.validations
        passing_validations = sum(
            result.status == "passed" and result.isolated for result in validations
        )

        controls = [
            self._control(
                "OWASP-SCVS-1.1",
                "Direct and transitive component inventory",
                "pass" if complete_graph else "partial",
                {
                    "components": len(report.components),
                    "complete_dependency_graphs": sum(
                        component.dependency_graph_complete
                        for component in report.components
                    ),
                },
                "Dependency graph completeness is explicitly recorded per component.",
            ),
            self._control(
                "OWASP-SCVS-1.3",
                "Machine-readable component inventory",
                "pass" if report.components else "not_assessed",
                {"components": len(report.components), "identifier": "Package URL"},
                "Inventory is stored in the tenant-scoped scan record.",
            ),
            self._control(
                "OWASP-SCVS-2.1",
                "Structured machine-readable SBOM",
                "pass" if sboms_present else "fail",
                {"formats": sorted(kind for kind in by_kind if kind in {"cyclonedx", "spdx"})},
                "CycloneDX 1.7 and SPDX 2.3 artifacts are generated automatically.",
            ),
            self._control(
                "OWASP-SCVS-2.3",
                "Unique SBOM identifier",
                "pass" if sboms_present else "fail",
                {
                    "cyclonedx_serial": report.sbom.get("serialNumber"),
                    "spdx_namespace": report.spdx.get("documentNamespace"),
                },
                "Both SBOM formats contain deterministic document identifiers.",
            ),
            self._control(
                "OWASP-SCVS-2.4/2.5",
                "SBOM signing and signature verification",
                "pass" if sboms_signed else "fail",
                {
                    "signed": sboms_signed,
                    "signature_format": "DSSE",
                    "algorithm": "Ed25519",
                },
                (
                    "Both SBOMs have DSSE signatures."
                    if sboms_signed
                    else "Signing identity is not configured; published SBOMs are unsigned."
                ),
            ),
            self._control(
                "NIST-SSDF-PS.2",
                "Mechanism for verifying release integrity",
                "pass" if sboms_signed else "partial",
                {"signed_evidence": sboms_signed, "published_artifacts": len(by_kind)},
                "Immutable hashes exist; public-key authenticity requires configured signing.",
            ),
            self._control(
                "NIST-SSDF-PS.3",
                "Archive release provenance",
                "pass" if sboms_present else "partial",
                {
                    "commit_sha": report.commit_sha,
                    "artifact_ids": report.artifact_ids,
                    "component_hashes": sum(bool(item.hashes) for item in report.components),
                },
                "SBOMs and scan evidence are retained immutably; component hashes "
                "vary by ecosystem.",
            ),
            self._control(
                "NIST-SSDF-PW.7",
                "Review human-readable code",
                "pass" if "deep_sast" in report.providers else "not_assessed",
                report.providers.get("deep_sast", {}),
                "Deterministic source review and bounded Python semantic analysis were executed.",
            ),
            self._control(
                "NIST-SSDF-PW.8",
                "Test executable code",
                (
                    "pass"
                    if validations and passing_validations == len(validations)
                    else "partial"
                    if validations
                    else "not_assessed"
                ),
                {"validations": len(validations), "passing": passing_validations},
                "Only isolated validations that actually passed count as passing evidence.",
            ),
            self._control(
                "NIST-SSDF-RV.1",
                "Identify and confirm vulnerabilities",
                (
                    "pass"
                    if report.providers.get("vulnerability_intelligence", {}).get("status")
                    in {"available", "partial"}
                    else "not_assessed"
                ),
                {
                    "findings": len(report.findings),
                    "provider": report.providers.get("vulnerability_intelligence", {}),
                },
                "Provider status and finding evidence are retained in the scan.",
            ),
            self._control(
                "NIST-SSDF-RV.2",
                "Assess, prioritize, and remediate vulnerabilities",
                "pass" if report.candidates else "not_assessed",
                {
                    "candidates": len(report.candidates),
                    "validated": passing_validations,
                },
                "Recommendations are proposals until isolated validation and policy gates pass.",
            ),
        ]
        status_counts = Counter(control["status"] for control in controls)
        compliance = {
            "schema": "kimi-compliance-evidence/v1",
            "generated_at": datetime.now(UTC).isoformat(),
            "organization_id": report.organization_id,
            "scan_id": report.id,
            "repository": report.repository_name,
            "commit_sha": report.commit_sha,
            "assessment_scope": [
                "NIST SSDF 1.1 selected practices",
                "OWASP SCVS 1.0 selected controls",
            ],
            "disclaimer": (
                "Evidence mapping only. This report is not certification, legal advice, or a claim "
                "of complete framework conformance."
            ),
            "summary": dict(status_counts),
            "controls": controls,
            "license_summary": {
                "components": len(report.components),
                "with_declared_license": known_licenses,
                "unknown_license": len(report.components) - known_licenses,
                "policy_status": "not_configured",
                "licenses": sorted(
                    {license_id for item in report.components for license_id in item.licenses}
                ),
            },
            "evidence_artifacts": [
                {
                    "id": artifact.id,
                    "kind": artifact.kind,
                    "sha256": artifact.sha256,
                    "signature_status": artifact.signature_status,
                }
                for artifact in published_artifacts
            ],
        }
        executive = self.executive_summary(report, compliance)
        return compliance, executive

    @staticmethod
    def executive_summary(report: ScanReport, compliance: dict[str, Any]) -> dict[str, Any]:
        critical = sum(item.severity.value == "critical" for item in report.findings)
        high = sum(item.severity.value == "high" for item in report.findings)
        return {
            "schema": "kimi-executive-security-report/v1",
            "generated_at": datetime.now(UTC).isoformat(),
            "scan_id": report.id,
            "repository": report.repository_name,
            "headline": (
                f"{critical} critical and {high} high-severity findings were observed; "
                f"{len(report.candidates)} remediation candidates were evaluated."
            ),
            "risk": {
                "maximum_score": report.summary.get("maximum_risk", 0),
                "critical_findings": critical,
                "high_findings": high,
                "finding_count": len(report.findings),
            },
            "assurance": {
                "components": len(report.components),
                "isolated_validations": sum(item.isolated for item in report.validations),
                "passing_validations": sum(
                    item.status == "passed" and item.isolated for item in report.validations
                ),
                "control_results": compliance["summary"],
            },
            "decisions_required": [
                candidate.title
                for candidate in report.candidates
                if candidate.status.value in {"proposed", "validated"}
            ][:20],
            "limitations": [
                *report.warnings,
                "Modeled risk and simulation results are not observed breach probabilities.",
                "Framework mappings are evidence assessments, not certification.",
            ],
        }

    @staticmethod
    def _control(
        identifier: str,
        title: str,
        status: str,
        evidence: dict[str, Any],
        explanation: str,
    ) -> dict[str, Any]:
        return {
            "control_id": identifier,
            "title": title,
            "status": status,
            "evidence": evidence,
            "explanation": explanation,
        }
