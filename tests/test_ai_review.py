import json
from pathlib import Path

import httpx
import pytest

from kimi.services.ai_review import OpenAIResponsesReviewer


@pytest.mark.anyio
async def test_ai_review_uses_redacted_structured_evidence_and_validates_citations(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        'API_KEY = "super-secret-value"\nvalue = input()\neval(value)\n',
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-key"
        payload = json.loads(request.content)
        assert payload["store"] is False
        assert payload["text"]["format"]["type"] == "json_schema"
        submitted = payload["input"][1]["content"]
        assert "super-secret-value" not in submitted
        assert "[credential-like value redacted]" in submitted
        output = {
            "findings": [
                {
                    "title": "Untrusted input reaches eval",
                    "description": "Input is evaluated as Python code.",
                    "severity": "high",
                    "confidence": "high",
                    "file_path": "app.py",
                    "line": 3,
                    "remediation": "Remove eval and use a constrained parser.",
                    "reasoning": "Line 2 receives input and line 3 evaluates it.",
                },
                {
                    "title": "Fabricated path",
                    "description": "Invalid citation.",
                    "severity": "high",
                    "confidence": "high",
                    "file_path": "not-submitted.py",
                    "line": 1,
                    "remediation": "None.",
                    "reasoning": "No evidence.",
                },
            ]
        }
        return httpx.Response(
            200,
            json={
                "id": "resp_test",
                "output": [
                    {"content": [{"type": "output_text", "text": json.dumps(output)}]}
                ],
            },
        )

    reviewer = OpenAIResponsesReviewer(
        api_key="test-key",
        model="test-model",
        api_url="https://example.test/v1/responses",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    report = await reviewer.review(tmp_path, organization_id="tenant-a")

    assert report["status"] == "completed"
    assert report["response_id"] == "resp_test"
    assert len(report["findings"]) == 1
    assert report["findings"][0].evidence[0].kind.value == "inferred"
    assert "unsubmitted path" in report["warnings"][0]


@pytest.mark.anyio
async def test_ai_review_is_explicitly_disabled_without_credentials(tmp_path: Path) -> None:
    reviewer = OpenAIResponsesReviewer(
        api_key="",
        model="test-model",
        api_url="https://example.test/v1/responses",
        enabled=False,
    )

    report = await reviewer.review(tmp_path)

    assert report["status"] == "disabled"
    assert report["configured"] is False
    assert report["findings"] == []
