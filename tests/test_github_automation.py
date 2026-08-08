from __future__ import annotations

import hashlib
import hmac
import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from kimi.api import create_router
from kimi.config import Settings
from kimi.domain import (
    GitHubRepositoryScanRequest,
    GitHubSyncRequest,
    JobStatus,
    ScanReport,
    ScanStatus,
)
from kimi.services.automation import GitHubAutomationService, verify_github_signature
from kimi.services.github import (
    GitHubProvider,
    GitHubProviderError,
    GitHubRepository,
    SyncedRepository,
    parse_github_repository_url,
)
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore


def _settings(tmp_path: Path, *, secret: str = "") -> Settings:
    return Settings(
        workspace_root=tmp_path,
        database_path=tmp_path / "kimi.db",
        allow_local_execution=False,
        osv_api_url="https://osv.invalid",
        monte_carlo_runs=100,
        cors_origins=(),
        enable_external_intel=False,
        enable_registry_intel=False,
        enable_exploit_intel=False,
        github_webhook_secret=secret,
        github_sync_root=tmp_path / "synced",
        automation_poll_seconds=1,
    )


def _repository(index: int = 1) -> GitHubRepository:
    return GitHubRepository(
        external_id=str(index),
        full_name=f"acme/repository-{index}",
        name=f"repository-{index}",
        default_branch="main",
        private=False,
        archived=False,
        html_url=f"https://github.com/acme/repository-{index}",
    )


def _github_record(index: int, *, archived: bool = False) -> dict[str, Any]:
    return {
        "id": index,
        "full_name": f"acme/repository-{index}",
        "name": f"repository-{index}",
        "default_branch": "main",
        "private": False,
        "archived": archived,
        "html_url": f"https://github.com/acme/repository-{index}",
    }


def _archive(sha: str, files: dict[str, bytes] | None = None) -> bytes:
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        for name, content in (files or {"package.json": b'{"name":"demo"}'}).items():
            info = tarfile.TarInfo(f"acme-demo-{sha}/{name}")
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return payload.getvalue()


class FakeProvider:
    def __init__(self, root: Path, repositories: list[GitHubRepository]) -> None:
        self.root = root
        self.repositories = repositories
        self.sync_calls = 0

    async def discover(self, *_args, **kwargs):
        selected = kwargs.get("names")
        limit = kwargs["limit"]
        repositories = [
            item
            for item in self.repositories
            if not selected or item.name.lower() in selected
        ][:limit]
        return repositories, {
            "provider": "fake-github",
            "authenticated": False,
            "visibility": "public_only",
        }

    async def repository_from_url(self, repository_url: str):
        full_name = parse_github_repository_url(repository_url)
        repository = next(
            (item for item in self.repositories if item.full_name == full_name), None
        )
        if repository is None:
            raise GitHubProviderError("repository not found")
        return repository, {
            "provider": "fake-github",
            "authenticated": False,
            "visibility": "public_only",
            "repository": repository.full_name,
        }

    async def sync_repository(self, full_name: str, ref: str) -> SyncedRepository:
        self.sync_calls += 1
        commit = ref if len(ref) == 40 else f"{self.sync_calls:040x}"
        destination = self.root / full_name.replace("/", "-") / commit
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
        return SyncedRepository(destination, commit, False)


class RecordingWorkflow:
    def __init__(self, store: SQLiteStore, settings: Settings) -> None:
        self.store = store
        self.settings = settings
        self.requests = []

    async def run(self, request):
        self.requests.append(request)
        report = ScanReport(
            organization_id=request.organization_id,
            repository_name=request.repository_name,
            repository_path=request.repository_path,
            commit_sha=request.commit_sha,
            status=ScanStatus.COMPLETED,
            completed_at=datetime.now(UTC),
        )
        self.store.save_scan(report)
        return report


@pytest.mark.anyio
async def test_github_discovery_paginates_filters_and_reports_rate_limit(
    tmp_path: Path,
) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        page = int(request.url.params["page"])
        records = (
            [_github_record(index) for index in range(1, 101)]
            if page == 1
            else [_github_record(101), _github_record(102, archived=True)]
        )
        return httpx.Response(
            200,
            json=records,
            headers={"x-ratelimit-remaining": "4998", "x-ratelimit-limit": "5000"},
        )

    provider = GitHubProvider(
        "https://api.github.test",
        "token-value",
        tmp_path,
        transport=httpx.MockTransport(handler),
    )
    repositories, status = await provider.discover("acme", limit=200)

    assert len(repositories) == 101
    assert len(calls) == 2
    assert calls[0].headers["authorization"] == "Bearer token-value"
    assert calls[0].headers["x-github-api-version"] == "2026-03-10"
    assert status["rate_limit_remaining"] == 4998
    assert status["authenticated"] is True


@pytest.mark.anyio
async def test_github_archive_sync_is_immutable_and_bounded(tmp_path: Path) -> None:
    sha = "a" * 40
    archive = _archive(sha)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=archive)

    provider = GitHubProvider(
        "https://api.github.test",
        "",
        tmp_path / "sync",
        transport=httpx.MockTransport(handler),
    )
    first = await provider.sync_repository("acme/demo", sha)
    second = await provider.sync_repository("acme/demo", sha)

    assert first.commit_sha == sha
    assert (first.path / "package.json").is_file()
    assert first.reused is False
    assert second.path == first.path
    assert second.reused is True

    limited = GitHubProvider(
        "https://api.github.test",
        "",
        tmp_path / "limited",
        max_archive_bytes=10,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GitHubProviderError, match="byte limit"):
        await limited.sync_repository("acme/demo", sha)


@pytest.mark.anyio
async def test_github_branch_is_resolved_to_full_commit_before_archive_download(
    tmp_path: Path,
) -> None:
    sha = "e" * 40
    archive = _archive(sha)
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": sha})
        return httpx.Response(200, content=archive)

    provider = GitHubProvider(
        "https://api.github.test",
        "",
        tmp_path / "sync",
        transport=httpx.MockTransport(handler),
    )
    result = await provider.sync_repository("acme/demo", "feature/security")

    assert result.commit_sha == sha
    assert paths == [
        "/repos/acme/demo/commits/feature/security",
        f"/repos/acme/demo/tarball/{sha}",
    ]


@pytest.mark.anyio
async def test_github_repository_url_lookup_is_strict_and_reads_metadata(
    tmp_path: Path,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_github_record(1))

    provider = GitHubProvider(
        "https://api.github.test",
        "",
        tmp_path / "sync",
        transport=httpx.MockTransport(handler),
    )
    repository, status = await provider.repository_from_url(
        "https://github.com/acme/repository-1.git"
    )

    assert repository.full_name == "acme/repository-1"
    assert requests[0].url.path == "/repos/acme/repository-1"
    assert status["repository"] == "acme/repository-1"
    for invalid in (
        "http://github.com/acme/repository-1",
        "https://example.com/acme/repository-1",
        "https://github.com/acme/repository-1/issues",
        "https://token@github.com/acme/repository-1",
    ):
        with pytest.raises(GitHubProviderError):
            parse_github_repository_url(invalid)


def test_github_archive_rejects_path_traversal_and_skips_links(tmp_path: Path) -> None:
    sha = "b" * 40
    provider = GitHubProvider("https://api.github.test", "", tmp_path / "sync")
    traversal = _archive(sha, {"../outside.txt": b"unsafe"})
    with pytest.raises(GitHubProviderError, match="escapes"):
        provider._extract_archive("acme", "demo", sha, traversal)

    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        link = tarfile.TarInfo(f"acme-demo-{sha}/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        archive.addfile(link)
    result = provider._extract_archive("acme", "linked-demo", sha, payload.getvalue())
    assert result.skipped_entries == (f"acme-demo-{sha}/link",)
    assert not (result.path / "link").exists()


@pytest.mark.anyio
async def test_sync_queue_processes_job_and_updates_registration(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    provider = FakeProvider(settings.github_sync_root, [_repository()])
    workflow = RecordingWorkflow(store, settings)
    automation = GitHubAutomationService(settings, store, workflow, provider)

    result = await automation.synchronize(
        GitHubSyncRequest(organization_id="tenant-a", github_owner="acme")
    )
    processed = await automation.process_pending(1, "tenant-a")

    assert result["registrations"] == 1
    assert len(processed) == 1
    assert processed[0].status is JobStatus.COMPLETED
    assert processed[0].scan_id
    registration = store.list_registrations("tenant-a")[0]
    assert registration.last_commit_sha == processed[0].commit_sha
    assert registration.last_scan_id == processed[0].scan_id
    assert len(workflow.requests) == 1


@pytest.mark.anyio
async def test_repository_url_import_runs_exact_job_immediately(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    provider = FakeProvider(settings.github_sync_root, [_repository()])
    workflow = RecordingWorkflow(store, settings)
    automation = GitHubAutomationService(settings, store, workflow, provider)

    result = await automation.scan_repository_url(
        GitHubRepositoryScanRequest(
            organization_id="tenant-a",
            repository_url="https://github.com/acme/repository-1",
            ref="main",
        )
    )

    assert result["job"].status is JobStatus.COMPLETED
    assert result["job"].trigger == "repository_url"
    assert result["scan"].id == result["job"].scan_id
    assert result["registration"].last_scan_id == result["scan"].id
    assert len(workflow.requests) == 1


@pytest.mark.anyio
async def test_repository_url_scan_api_runs_and_returns_scan(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    workflow = RecordingWorkflow(store, settings)
    automation = GitHubAutomationService(
        settings,
        store,
        workflow,
        FakeProvider(settings.github_sync_root, [_repository()]),
    )
    app = FastAPI()
    app.include_router(create_router(workflow, store, automation))

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/github/repository-scans",
            headers={"X-Organization-ID": "tenant-a"},
            json={
                "organization_id": "tenant-a",
                "repository_url": "https://github.com/acme/repository-1",
            },
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["job"]["status"] == "completed"
    assert payload["scan"]["id"] == payload["job"]["scan_id"]


@pytest.mark.anyio
async def test_automation_handles_one_hundred_twenty_repositories(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    repositories = [_repository(index) for index in range(1, 121)]
    automation = GitHubAutomationService(
        settings,
        store,
        RecordingWorkflow(store, settings),
        FakeProvider(settings.github_sync_root, repositories),
    )

    result = await automation.synchronize(
        GitHubSyncRequest(
            organization_id="large-org",
            github_owner="acme",
            max_repositories=120,
        )
    )

    assert result["registrations"] == 120
    assert len(store.list_registrations("large-org")) == 120
    assert len(store.list_jobs("large-org", 500)) == 120


@pytest.mark.anyio
async def test_failed_jobs_retry_then_reach_durable_failed_state(tmp_path: Path) -> None:
    class FailingProvider(FakeProvider):
        async def sync_repository(self, full_name: str, ref: str) -> SyncedRepository:
            raise GitHubProviderError("provider unavailable")

    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    automation = GitHubAutomationService(
        settings,
        store,
        RecordingWorkflow(store, settings),
        FailingProvider(settings.github_sync_root, [_repository()]),
    )
    await automation.synchronize(
        GitHubSyncRequest(organization_id="tenant-a", github_owner="acme")
    )

    for attempt in range(1, 4):
        processed = await automation.process_pending(1, "tenant-a")
        assert len(processed) == 1
        job = processed[0]
        assert job.attempts == attempt
        if attempt < 3:
            assert job.status is JobStatus.QUEUED
            job.scheduled_at = datetime.now(UTC)
            store.save_job(job)

    stored = store.list_jobs("tenant-a")[0]
    assert stored.status is JobStatus.FAILED
    assert stored.attempts == 3
    assert "provider unavailable" in (stored.error or "")

    retried = automation.retry_failed(stored.id, "tenant-a")
    assert retried.status is JobStatus.QUEUED
    assert retried.attempts == 0
    assert retried.error is None
    with pytest.raises(ValueError, match="Only a failed"):
        automation.retry_failed(stored.id, "tenant-a")


def test_running_job_is_recovered_after_worker_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    store = SQLiteStore(settings.database_path)
    automation = GitHubAutomationService(
        settings,
        store,
        RecordingWorkflow(store, settings),
        FakeProvider(settings.github_sync_root, [_repository()]),
    )

    registration = automation._registration("tenant-a", _repository(), 1440, None)
    store.save_registration(registration)
    automation._enqueue(
        registration,
        ref="main",
        commit_sha=None,
        trigger="test",
        dedup_suffix="restart",
    )
    claimed = store.claim_next_job("tenant-a")

    assert claimed is not None and claimed.status is JobStatus.RUNNING
    assert store.recover_running_jobs() == 1
    recovered = store.get_job(claimed.id, "tenant-a")
    assert recovered is not None and recovered.status is JobStatus.QUEUED
    assert recovered.error == "Recovered after worker restart"


def test_webhook_signature_and_delivery_deduplication(tmp_path: Path) -> None:
    settings = _settings(tmp_path, secret="webhook-secret")
    store = SQLiteStore(settings.database_path)
    automation = GitHubAutomationService(
        settings,
        store,
        RecordingWorkflow(store, settings),
        FakeProvider(settings.github_sync_root, []),
    )
    sha = "c" * 40
    payload = {
        "organization": {"login": "acme"},
        "after": sha,
        "repository": _github_record(7),
    }
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-secret", body, hashlib.sha256).hexdigest()

    assert verify_github_signature("webhook-secret", body, signature)
    assert not verify_github_signature("wrong", body, signature)
    organization, job, duplicate = automation.enqueue_webhook("push", "delivery-1", payload)
    _, repeated_job, repeated = automation.enqueue_webhook("push", "delivery-1", payload)

    assert organization == "acme"
    assert job is not None and job.commit_sha == sha
    assert duplicate is False
    assert repeated_job is None
    assert repeated is True


@pytest.mark.anyio
async def test_webhook_api_rejects_invalid_signature_and_accepts_valid_one(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path, secret="webhook-secret")
    store = SQLiteStore(settings.database_path)
    workflow = ScanWorkflow(settings, store)
    automation = GitHubAutomationService(
        settings,
        store,
        workflow,
        FakeProvider(settings.github_sync_root, []),
    )
    app = FastAPI()
    app.include_router(create_router(workflow, store, automation))
    payload = {
        "organization": {"login": "acme"},
        "after": "d" * 40,
        "repository": _github_record(8),
    }
    body = json.dumps(payload, separators=(",", ":")).encode()
    signature = "sha256=" + hmac.new(b"webhook-secret", body, hashlib.sha256).hexdigest()
    headers = {
        "X-GitHub-Event": "push",
        "X-GitHub-Delivery": "delivery-api-1",
        "X-Hub-Signature-256": signature,
        "Content-Type": "application/json",
    }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        rejected = await client.post(
            "/api/v1/github/webhooks",
            content=body,
            headers={**headers, "X-Hub-Signature-256": "sha256=invalid"},
        )
        accepted = await client.post(
            "/api/v1/github/webhooks", content=body, headers=headers
        )
        jobs = await client.get(
            "/api/v1/automation/jobs", headers={"X-Organization-ID": "acme"}
        )

    assert rejected.status_code == 403
    assert accepted.status_code == 200
    assert accepted.json()["job"]["commit_sha"] == "d" * 40
    assert len(jobs.json()) == 1
