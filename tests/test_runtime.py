from pathlib import Path

from kimi.domain import RuntimeEvent
from kimi.services.runtime import RuntimeObservationService
from kimi.storage import SQLiteStore


def test_runtime_observer_recommends_holding_unhealthy_canary(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "runtime.db")
    observer = RuntimeObservationService(store)
    result = observer.observe(
        RuntimeEvent(
            repository_name="checkout",
            environment="production-canary",
            event_type="deployment_window",
            signals={
                "error_rate": 0.12,
                "latency_ratio": 1.8,
                "health_check_failures": 4,
            },
        )
    )
    assert result.health == "critical"
    assert result.requires_human is True
    assert result.recommended_action == "pause_rollout_and_review_rollback"
    assert store.list_runtime_events("default")[0].repository_name == "checkout"
