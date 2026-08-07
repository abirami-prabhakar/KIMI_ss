from __future__ import annotations

import re

from kimi.domain import Component, Finding, PatchCandidate

ALTERNATIVES = {
    ("npm", "request"): ["undici", "axios"],
    ("npm", "moment"): ["date-fns", "dayjs"],
    ("pypi", "pycrypto"): ["pycryptodome", "cryptography"],
}


class SecureDependencyRecommendationEngine:
    def alternatives(self, component: Component) -> list[str]:
        return ALTERNATIVES.get((component.ecosystem.lower(), component.name.lower()), [])


class PatchGenerator:
    def __init__(self) -> None:
        self.recommendations = SecureDependencyRecommendationEngine()

    def generate(
        self, findings: list[Finding], components: list[Component]
    ) -> list[PatchCandidate]:
        components_by_purl = {item.purl: item for item in components}
        candidates: list[PatchCandidate] = []
        for finding in findings:
            if not finding.component_purl:
                continue
            component = components_by_purl.get(finding.component_purl)
            if not component:
                continue
            if finding.category == "malicious_package":
                candidates.append(
                    PatchCandidate(
                        finding_id=finding.id,
                        strategy="quarantine_remove",
                        title=f"Remove and quarantine {component.name}",
                        description=(
                            "Remove the known malicious package, invalidate build caches, "
                            "and rotate potentially exposed credentials."
                        ),
                        changed_files=[component.manifest_path],
                        patch=self._patch_description(component, None, "remove"),
                        security_score=100,
                        compatibility_score=55,
                        operational_score=60,
                        rationale=[
                            "Known-malicious dependencies cannot be safely retained.",
                            "Incident-response review is required because install-time "
                            "execution may have occurred.",
                        ],
                    )
                )
                continue
            fixed = str(finding.factors.get("fixed_version") or "") or None
            if fixed:
                candidates.append(
                    self._candidate(
                        finding,
                        component,
                        "minimum_safe_upgrade",
                        fixed,
                        security=94,
                        compatibility=92,
                        operations=92,
                        rationale=[
                            "Uses the smallest advisory-supported version change.",
                            "Minimizes application behavior changes while removing the "
                            "known vulnerable range.",
                        ],
                    )
                )
                compatible = next_minor(fixed)
                candidates.append(
                    self._candidate(
                        finding,
                        component,
                        "latest_compatible_line",
                        compatible,
                        security=96,
                        compatibility=82,
                        operations=86,
                        rationale=[
                            "Moves beyond the first fixed release to a newer compatible line.",
                            "Requires registry validation before implementation because "
                            "the target may not exist.",
                        ],
                    )
                )
            for alternative in self.recommendations.alternatives(component):
                candidates.append(
                    PatchCandidate(
                        finding_id=finding.id,
                        strategy="dependency_replacement",
                        title=f"Replace {component.name} with {alternative}",
                        description=(
                            "Evaluate a maintained alternative rather than retaining "
                            "the current dependency."
                        ),
                        changed_files=[component.manifest_path],
                        patch=self._patch_description(component, alternative, "replace"),
                        security_score=90,
                        compatibility_score=55,
                        operational_score=70,
                        rationale=[
                            "Alternative selected from the curated recommendation policy.",
                            "API and behavioral compatibility must be established in "
                            "the digital twin.",
                        ],
                    )
                )
        for candidate in candidates:
            candidate.overall_score = round(
                candidate.security_score * 0.5
                + candidate.compatibility_score * 0.3
                + candidate.operational_score * 0.2,
                1,
            )
        return sorted(candidates, key=lambda item: item.overall_score, reverse=True)

    @staticmethod
    def _candidate(
        finding: Finding,
        component: Component,
        strategy: str,
        target: str,
        *,
        security: float,
        compatibility: float,
        operations: float,
        rationale: list[str],
    ) -> PatchCandidate:
        return PatchCandidate(
            finding_id=finding.id,
            strategy=strategy,
            title=f"Upgrade {component.name} {component.version} → {target}",
            description=(
                f"Update {component.name} to a candidate version outside the known "
                "vulnerable range."
            ),
            target_version=target,
            changed_files=[component.manifest_path],
            patch=PatchGenerator._patch_description(component, target, "upgrade"),
            security_score=security,
            compatibility_score=compatibility,
            operational_score=operations,
            rationale=rationale,
        )

    @staticmethod
    def _patch_description(component: Component, target: str | None, action: str) -> str:
        # A provider converts this structured intent into an ecosystem-aware patch.
        return (
            f"action={action}\necosystem={component.ecosystem}\npackage={component.name}\n"
            f"from={component.version}\nto={target or ''}\nmanifest={component.manifest_path}\n"
        )


def next_minor(version: str) -> str:
    parts = [int(item) for item in re.findall(r"\d+", version)[:3]]
    while len(parts) < 3:
        parts.append(0)
    return f"{parts[0]}.{parts[1] + 1}.0"
