from pathlib import Path

from kimi.services.runtime import RuntimeObservationService
from kimi.services.telemetry import OTLPMetricsConnector
from kimi.storage import SQLiteStore


def test_otlp_json_metrics_create_persisted_runtime_observation(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    connector = OTLPMetricsConnector(RuntimeObservationService(store))
    payload = {
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "payments"}},
                        {
                            "key": "deployment.environment.name",
                            "value": {"stringValue": "canary"},
                        },
                    ]
                },
                "scopeMetrics": [
                    {
                        "metrics": [
                            {
                                "name": "kimi.error_rate",
                                "gauge": {"dataPoints": [{"asDouble": 0.12}]},
                            },
                            {
                                "name": "kimi.health_check_failures",
                                "sum": {"dataPoints": [{"asInt": "4"}]},
                            },
                        ]
                    }
                ],
            }
        ]
    }

    result = connector.ingest(payload, "tenant-a")

    assert result["events_created"] == 1
    assert result["results"][0].health == "critical"
    events = store.list_runtime_events("tenant-a")
    assert len(events) == 1
    assert events[0].repository_name == "payments"
    assert events[0].signals["error_rate"] == 0.12
    assert events[0].signals["health_check_failures"] == 4
