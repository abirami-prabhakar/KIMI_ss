import httpx
import pytest

from kimi.domain import ReleaseRecord
from kimi.services.release import GitHubReleaseProvider


@pytest.mark.anyio
async def test_github_release_creates_commit_branch_and_pull_request() -> None:
    calls: list[tuple[str, str]] = []
    blob_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal blob_count
        calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method == "GET" and path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "a" * 40}})
        if request.method == "GET" and path.endswith(f"/git/commits/{'a' * 40}"):
            return httpx.Response(200, json={"tree": {"sha": "tree-base"}})
        if request.method == "POST" and path.endswith("/git/blobs"):
            blob_count += 1
            return httpx.Response(201, json={"sha": f"blob-{blob_count}"})
        if request.method == "POST" and path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "tree-new"})
        if request.method == "POST" and path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "b" * 40})
        if request.method == "POST" and path.endswith("/git/refs"):
            return httpx.Response(201, json={"ref": "refs/heads/kimi/patch"})
        if request.method == "POST" and path.endswith("/pulls"):
            return httpx.Response(
                201,
                json={"number": 17, "html_url": "https://github.test/org/repo/pull/17"},
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    provider = GitHubReleaseProvider(
        api_url="https://api.github.test",
        token="write-token",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    result = await provider.create_pull_request(
        repository="org/repo",
        base_branch="main",
        head_branch="kimi/patch",
        artifacts={"package.json": "{}", "package-lock.json": "{}"},
        title="Upgrade dependency",
        body="Validated evidence",
    )

    assert result["number"] == 17
    assert result["head_sha"] == "b" * 40
    assert result["files"] == ["package-lock.json", "package.json"]
    assert calls[-1] == ("POST", "/repos/org/repo/pulls")


@pytest.mark.anyio
async def test_github_release_merge_is_sha_guarded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "PUT"
        assert request.url.path == "/repos/org/repo/pulls/17/merge"
        assert b'"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"' in request.content
        return httpx.Response(200, json={"merged": True, "sha": "c" * 40})

    provider = GitHubReleaseProvider(
        api_url="https://api.github.test",
        token="write-token",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    release = ReleaseRecord(
        organization_id="tenant-a",
        scan_id="scan-1",
        candidate_id="candidate-1",
        repository_full_name="org/repo",
        base_branch="main",
        head_branch="kimi/patch",
        pull_request_number=17,
        head_sha="b" * 40,
        status="pull_request_open",
        requires_human=False,
    )

    result = await provider.merge(release, release.head_sha)

    assert result["merged"] is True
    assert result["sha"] == "c" * 40
