import httpx
import pytest

from kimi.domain import PatchCandidate
from kimi.services.registry import PackageRegistryVerifier


def upgrade_candidate() -> PatchCandidate:
    return PatchCandidate(
        finding_id="finding-test",
        strategy="minimum_safe_upgrade",
        title="Upgrade lodash",
        description="Use the advisory-fixed version",
        target_version="4.17.21",
        patch=(
            "action=upgrade\necosystem=npm\npackage=lodash\n"
            "from=4.17.20\nto=4.17.21\nmanifest=package.json\n"
        ),
    )


@pytest.mark.anyio
async def test_registry_verifier_records_authoritative_version_metadata() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://registry.npmjs.org/lodash/4.17.21"
        return httpx.Response(
            200,
            json={
                "name": "lodash",
                "version": "4.17.21",
                "license": "MIT",
                "repository": {"url": "git+https://github.com/lodash/lodash.git"},
                "maintainers": [{"name": "maintainer"}],
                "dist": {"integrity": "sha512-test"},
            },
        )

    candidate = upgrade_candidate()
    verifier = PackageRegistryVerifier(transport=httpx.MockTransport(handler))
    summary = await verifier.verify_all([candidate])

    assert summary["verified"] == 1
    assert candidate.registry_evidence == {
        "status": "verified",
        "source": "npm-registry",
        "package": "lodash",
        "requested_version": "4.17.21",
        "resolved_version": "4.17.21",
        "license": "MIT",
        "repository_url": "git+https://github.com/lodash/lodash.git",
        "publisher_count": 1,
        "deprecated": False,
        "artifact_integrity": "sha512-test",
    }


@pytest.mark.anyio
async def test_registry_verifier_rejects_nonexistent_target() -> None:
    candidate = upgrade_candidate()
    candidate.target_version = "99.99.99"
    candidate.patch = candidate.patch.replace("4.17.21", "99.99.99")
    verifier = PackageRegistryVerifier(
        transport=httpx.MockTransport(lambda request: httpx.Response(404))
    )

    summary = await verifier.verify_all([candidate])

    assert summary["not_found"] == 1
    assert candidate.registry_evidence["status"] == "not_found"


@pytest.mark.anyio
async def test_registry_verifier_adds_openssf_scorecard_evidence() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "registry.npmjs.org":
            return httpx.Response(
                200,
                json={
                    "version": "4.17.21",
                    "repository": {"url": "git+https://github.com/lodash/lodash.git"},
                    "dist": {"integrity": "sha512-test"},
                },
            )
        assert str(request.url) == (
            "https://scorecard.test/projects/github.com/lodash/lodash"
        )
        return httpx.Response(
            200,
            json={
                "score": 7.8,
                "date": "2026-08-01",
                "repo": {"commit": "abc123"},
                "checks": [
                    {"name": "Maintained", "score": 10},
                    {"name": "Vulnerabilities", "score": 8},
                ],
            },
        )

    candidate = upgrade_candidate()
    summary = await PackageRegistryVerifier(
        transport=httpx.MockTransport(handler),
        scorecard_url="https://scorecard.test/projects",
    ).verify_all([candidate])

    scorecard = candidate.registry_evidence["openssf_scorecard"]
    assert summary["scorecard_available"] == 1
    assert scorecard["score"] == 7.8
    assert scorecard["checks"]["Maintained"] == 10
    assert scorecard["interpretation"] == "heuristic_external_signal"
