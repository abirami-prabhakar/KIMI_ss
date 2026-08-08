import httpx
import pytest

from kimi.domain import Component
from kimi.services.intelligence import VulnerabilityIntelligence


def component(name: str, version: str = "1.0.0") -> Component:
    return Component(
        name=name,
        version=version,
        ecosystem="npm",
        purl=f"pkg:npm/{name}@{version}",
        manifest_path="package-lock.json",
    )


@pytest.mark.anyio
async def test_osv_queries_are_deduplicated_and_sent_in_bounded_batches() -> None:
    batch_sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        queries = request.read()
        import json

        payload = json.loads(queries)
        batch_sizes.append(len(payload["queries"]))
        return httpx.Response(
            200, json={"results": [{} for _ in payload["queries"]]}
        )

    components = [component(f"package-{index}") for index in range(251)]
    components.append(components[0].model_copy())
    intelligence = VulnerabilityIntelligence(
        "https://osv.test/v1/querybatch",
        enable_external=True,
        transport=httpx.MockTransport(handler),
    )

    findings, status = await intelligence.analyze(components)

    assert findings == []
    assert batch_sizes == [250, 1]
    assert status["status"] == "available"
    assert status["queried_components"] == 251
    assert status["duplicate_queries_avoided"] == 1
    assert status["failed_queries"] == 0


@pytest.mark.anyio
async def test_osv_bad_query_is_isolated_and_pagination_is_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        if request.method == "GET":
            identifier = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"id": identifier, "summary": identifier})
        queries = json.loads(request.read())["queries"]
        if any(query["package"]["name"] == "bad-package" for query in queries):
            return httpx.Response(400, json={"message": "invalid package"})
        if queries[0].get("page_token"):
            return httpx.Response(
                200, json={"results": [{"vulns": [{"id": "OSV-SECOND"}]}]}
            )
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [{"id": "OSV-FIRST"}],
                        "next_page_token": "next-page",
                    }
                ]
            },
        )

    intelligence = VulnerabilityIntelligence(
        "https://osv.test/v1/querybatch",
        enable_external=True,
        transport=httpx.MockTransport(handler),
    )

    findings, status = await intelligence.analyze(
        [component("good-package"), component("bad-package")]
    )

    assert {finding.advisory_id for finding in findings} == {
        "OSV-FIRST",
        "OSV-SECOND",
    }
    assert status["status"] == "partial"
    assert status["queried_components"] == 2
    assert status["failed_queries"] == 1
    assert status["detail_requests"] == 2
    assert status["failed_detail_requests"] == 0
