from __future__ import annotations

from typing import Any

from kimi.domain import RuntimeEvent
from kimi.services.runtime import RuntimeObservationService

SIGNAL_NAMES = {
    "kimi.error_rate": "error_rate",
    "http.server.request.error_rate": "error_rate",
    "kimi.latency_ratio": "latency_ratio",
    "kimi.memory_ratio": "memory_ratio",
    "kimi.health_check_failures": "health_check_failures",
    "kimi.suspicious_connections": "suspicious_connections",
}


class OTLPMetricsConnector:
    """Consumes the OTLP JSON mapping for a bounded set of policy signals."""

    def __init__(self, runtime: RuntimeObservationService) -> None:
        self.runtime = runtime

    def ingest(self, payload: dict[str, Any], organization_id: str) -> dict[str, Any]:
        resources = payload.get("resourceMetrics")
        if not isinstance(resources, list):
            raise ValueError("OTLP JSON payload must contain resourceMetrics")
        results = []
        warnings: list[str] = []
        for resource_metric in resources[:1000]:
            if not isinstance(resource_metric, dict):
                continue
            resource = resource_metric.get("resource", {})
            attributes = otlp_attributes(
                resource.get("attributes", []) if isinstance(resource, dict) else []
            )
            repository = str(
                attributes.get("service.repository")
                or attributes.get("service.name")
                or "unknown-service"
            )
            environment = str(
                attributes.get("deployment.environment.name")
                or attributes.get("deployment.environment")
                or "unknown"
            )
            signals: dict[str, float | int | str | bool] = {}
            for scope in resource_metric.get("scopeMetrics", []):
                if not isinstance(scope, dict):
                    continue
                for metric in scope.get("metrics", []):
                    if not isinstance(metric, dict):
                        continue
                    target = SIGNAL_NAMES.get(str(metric.get("name", "")))
                    if not target:
                        continue
                    value = latest_metric_value(metric)
                    if value is not None:
                        signals[target] = value
            if not signals:
                warnings.append(f"No recognized policy signals for {repository}.")
                continue
            event = RuntimeEvent(
                organization_id=organization_id,
                repository_name=repository,
                environment=environment,
                event_type="otlp_metrics",
                signals=signals,
            )
            results.append(self.runtime.observe(event))
        return {
            "provider": "otlp-http-json",
            "status": "completed",
            "evidence_kind": "observed",
            "resource_metrics": len(resources),
            "events_created": len(results),
            "results": results,
            "warnings": warnings,
        }


def otlp_attributes(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, list):
        return {}
    attributes: dict[str, Any] = {}
    for item in raw:
        if not isinstance(item, dict) or not item.get("key"):
            continue
        value = item.get("value", {})
        if not isinstance(value, dict):
            continue
        scalar = next(
            (
                value[key]
                for key in (
                    "stringValue",
                    "boolValue",
                    "intValue",
                    "doubleValue",
                )
                if key in value
            ),
            None,
        )
        attributes[str(item["key"])] = scalar
    return attributes


def latest_metric_value(metric: dict[str, Any]) -> float | int | None:
    data = metric.get("gauge") or metric.get("sum")
    if not isinstance(data, dict):
        return None
    points = data.get("dataPoints", [])
    if not isinstance(points, list) or not points:
        return None
    point = points[-1]
    if not isinstance(point, dict):
        return None
    for key in ("asDouble", "asInt"):
        if key not in point:
            continue
        try:
            return float(point[key]) if key == "asDouble" else int(point[key])
        except (TypeError, ValueError):
            return None
    return None
