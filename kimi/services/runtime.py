from __future__ import annotations

from kimi.domain import (
    Confidence,
    Evidence,
    EvidenceKind,
    ObservationResult,
    RuntimeEvent,
)
from kimi.storage import SQLiteStore


class RuntimeObservationService:
    """Correlates deployment telemetry with scans and produces policy-safe advice."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def observe(self, event: RuntimeEvent) -> ObservationResult:
        self.store.save_runtime_event(event)
        anomalies: list[str] = []
        signals = event.signals
        error_rate = number(signals.get("error_rate"))
        latency_ratio = number(signals.get("latency_ratio"), 1.0)
        memory_ratio = number(signals.get("memory_ratio"), 1.0)
        health_failures = int(number(signals.get("health_check_failures")))
        suspicious_connections = int(number(signals.get("suspicious_connections")))

        if error_rate > 0.05:
            anomalies.append(f"Error rate {error_rate:.1%} exceeds 5% policy threshold")
        if latency_ratio > 1.5:
            anomalies.append(f"Latency increased to {latency_ratio:.2f}× baseline")
        if memory_ratio > 1.5:
            anomalies.append(f"Memory use increased to {memory_ratio:.2f}× baseline")
        if health_failures > 2:
            anomalies.append(f"{health_failures} health-check failures observed")
        if suspicious_connections:
            anomalies.append(f"{suspicious_connections} suspicious outbound connection(s) observed")

        if suspicious_connections or health_failures > 2:
            health, action, human = "critical", "pause_rollout_and_review_rollback", True
        elif anomalies:
            health, action, human = "degraded", "hold_canary_and_investigate", True
        else:
            health, action, human = "healthy", "continue_observation", False
        return ObservationResult(
            event_id=event.id,
            health=health,
            anomalies=anomalies,
            recommended_action=action,
            requires_human=human,
            evidence=[
                Evidence(
                    kind=EvidenceKind.OBSERVED,
                    source=f"runtime:{event.event_type}",
                    summary=f"Runtime event assessed as {health}",
                    confidence=Confidence.HIGH,
                    details={"signals": signals, "environment": event.environment},
                )
            ],
        )


def number(value: object, default: float = 0.0) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
