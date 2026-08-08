from __future__ import annotations

import math
import random
from collections import Counter

from kimi.domain import AttackPath, Finding, Reachability, SimulationResult


class AttackGraphBuilder:
    def from_findings(self, findings: list[Finding], internet_exposed: bool) -> list[AttackPath]:
        paths: list[AttackPath] = []
        for finding in findings:
            if finding.severity.value == "info":
                continue
            reachability = {
                Reachability.REACHABLE: 1.0,
                Reachability.CONDITIONALLY_REACHABLE: 0.85,
                Reachability.UNKNOWN: 0.55,
                Reachability.UNSUPPORTED: 0.5,
                Reachability.UNREACHABLE: 0.15,
            }[finding.reachability]
            exposure = 0.9 if internet_exposed else 0.4
            malicious = 0.95 if finding.category == "malicious_package" else 0.55
            base = min(0.95, reachability * exposure * malicious)
            paths.append(
                AttackPath(
                    name=finding.title,
                    steps=[
                        "attacker obtains an entry opportunity",
                        "condition associated with "
                        f"{finding.advisory_id or finding.category} is reached",
                        "application or build context is compromised",
                        "attacker attempts access to a protected organizational asset",
                    ],
                    base_probability=round(base, 4),
                    impact=min(1.0, finding.risk_score / 100 or 0.5),
                    controls={
                        "authentication_or_network_boundary": 0.35 if internet_exposed else 0.6,
                        "runtime_detection": 0.25,
                    },
                )
            )
        return paths


class MonteCarloAttackSimulator:
    def __init__(self, runs: int = 5000, seed: int = 7331) -> None:
        self.runs = runs
        self.seed = seed

    def simulate(self, paths: list[AttackPath]) -> SimulationResult:
        rng = random.Random(self.seed)
        successes = 0
        path_successes: Counter[str] = Counter()
        for _ in range(self.runs):
            compromised = False
            for path in paths:
                uncertain_base = min(1.0, max(0.0, rng.gauss(path.base_probability, 0.05)))
                effective = uncertain_base
                for effectiveness in path.controls.values():
                    sampled = min(1.0, max(0.0, rng.gauss(effectiveness, 0.08)))
                    effective *= 1 - sampled
                if rng.random() < effective:
                    path_successes[path.name] += 1
                    compromised = True
            successes += int(compromised)
        rate = successes / self.runs if self.runs else 0.0
        interval = wilson_interval(successes, self.runs)
        return SimulationResult(
            runs=self.runs,
            successful_runs=successes,
            modeled_success_rate=round(rate, 4),
            confidence_interval=(round(interval[0], 4), round(interval[1], 4)),
            paths=[
                {
                    "name": path.name,
                    "steps": path.steps,
                    "base_probability": path.base_probability,
                    "modeled_success_rate": round(path_successes[path.name] / self.runs, 4),
                    "impact": path.impact,
                    "controls": path.controls,
                }
                for path in paths
            ],
            assumptions=[
                "Results describe modeled runs, not the probability that the "
                "organization will be breached.",
                "Base likelihoods are heuristic until calibrated with external "
                "and organizational telemetry.",
                "Control effectiveness is sampled around documented assumptions.",
                f"Simulation uses deterministic seed {self.seed} for reproducibility.",
            ],
        )


def wilson_interval(successes: int, runs: int, z: float = 1.96) -> tuple[float, float]:
    if runs == 0:
        return (0.0, 0.0)
    proportion = successes / runs
    denominator = 1 + z * z / runs
    center = (proportion + z * z / (2 * runs)) / denominator
    margin = (
        z
        * math.sqrt(proportion * (1 - proportion) / runs + z * z / (4 * runs * runs))
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


class SupplyChainScenarioCatalog:
    SCENARIOS = {
        "malicious_install_script": [
            "package is selected by resolver",
            "install hook executes in build environment",
            "hook reads environment or filesystem",
            "payload attempts controlled egress",
        ],
        "dependency_confusion": [
            "internal package name is observed",
            "higher public version is published",
            "registry precedence selects public artifact",
            "untrusted artifact enters build",
        ],
        "typosquatting": [
            "developer selects a similar package name",
            "new publisher artifact is resolved",
            "package executes or is imported",
            "application context is exposed",
        ],
        "compromised_maintainer": [
            "maintainer account is taken over",
            "unexpected release is published",
            "provenance or behavior changes",
            "downstream repositories consume release",
        ],
        "mcp_tool_poisoning": [
            "tool description or output contains hostile instructions",
            "agent treats external content as trusted control text",
            "privileged tool invocation is requested",
            "policy gate blocks or permits the action",
        ],
    }

    def catalog(self) -> dict[str, list[str]]:
        return self.SCENARIOS


# Compatibility alias. The current implementation is a catalog, not active execution.
SupplyChainAttackSimulator = SupplyChainScenarioCatalog
