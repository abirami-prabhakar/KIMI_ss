from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from typing import Any

from anyio import to_thread

from kimi.config import Settings
from kimi.domain import (
    AuditEvent,
    GitHubRepositoryScanRequest,
    GitHubSyncRequest,
    JobStatus,
    RepositoryRegistration,
    ScanJob,
    ScanReport,
    ScanRequest,
)
from kimi.services.github import GitHubProvider, GitHubRepository
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore


class GitHubAutomationService:
    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        workflow: ScanWorkflow,
        provider: GitHubProvider | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.workflow = workflow
        sync_root = settings.github_sync_root or settings.workspace_root / ".kimi-synced"
        self.provider = provider or GitHubProvider(
            settings.github_api_url,
            settings.github_token,
            sync_root,
            max_archive_bytes=settings.github_max_archive_bytes,
        )
        self._processing_lock = asyncio.Lock()
        self._worker_task: asyncio.Task[None] | None = None

    async def synchronize(self, request: GitHubSyncRequest) -> dict[str, Any]:
        selected = {name.lower() for name in request.repositories} or None
        repositories, provider_status = await self.provider.discover(
            request.github_owner,
            names=selected,
            include_archived=request.include_archived,
            limit=request.max_repositories,
        )
        existing = {
            item.external_id: item
            for item in self.store.list_registrations(request.organization_id, 500)
        }
        jobs: list[ScanJob] = []
        now = datetime.now(UTC)
        for repository in repositories:
            registration = self._registration(
                request.organization_id,
                repository,
                request.rescan_interval_minutes,
                existing.get(repository.external_id),
            )
            self.store.save_registration(registration)
            job, _ = self._enqueue(
                registration,
                ref=repository.default_branch,
                commit_sha=None,
                trigger="github_sync",
                dedup_suffix=now.strftime("%Y%m%d%H%M"),
                internet_exposed=request.internet_exposed,
                business_criticality=request.business_criticality,
                generate_candidates=request.generate_candidates,
                run_simulation=request.run_simulation,
            )
            jobs.append(job)
        self._audit(
            request.organization_id,
            "github.repositories.discovered",
            request.github_owner,
            "success",
            {"repositories": len(repositories), **provider_status},
        )
        return {
            "provider": provider_status,
            "registrations": len(repositories),
            "jobs": jobs,
        }

    async def scan_repository_url(
        self, request: GitHubRepositoryScanRequest
    ) -> dict[str, Any]:
        repository, provider_status = await self.provider.repository_from_url(
            request.repository_url
        )
        existing = next(
            (
                item
                for item in self.store.list_registrations(request.organization_id, 500)
                if item.external_id == repository.external_id
            ),
            None,
        )
        registration = self._registration(
            request.organization_id,
            repository,
            request.rescan_interval_minutes,
            existing,
        )
        self.store.save_registration(registration)
        ref = request.ref.strip() if request.ref else repository.default_branch
        now = datetime.now(UTC)
        job, created = self._enqueue(
            registration,
            ref=ref,
            commit_sha=None,
            trigger="repository_url",
            dedup_suffix=f"{ref}:{now.strftime('%Y%m%d%H%M')}",
            internet_exposed=request.internet_exposed,
            business_criticality=request.business_criticality,
            generate_candidates=request.generate_candidates,
            run_simulation=request.run_simulation,
        )
        if created:
            async with self._processing_lock:
                claimed = self.store.claim_job(job.id, request.organization_id)
                if claimed is not None:
                    job = await self._process(claimed)
        else:
            job = self.store.get_job(job.id, request.organization_id) or job
        scan = (
            self.store.get_scan(job.scan_id, request.organization_id)
            if job.scan_id
            else None
        )
        registration = (
            self.store.get_registration(registration.id, request.organization_id)
            or registration
        )
        self._audit(
            request.organization_id,
            "github.repository_url.scanned",
            repository.full_name,
            "success" if job.status is JobStatus.COMPLETED else job.status.value,
            {"job_id": job.id, "scan_id": job.scan_id, "created": created},
        )
        return {
            "provider": provider_status,
            "registration": registration,
            "job": job,
            "scan": scan,
        }

    def enqueue_webhook(
        self, event_type: str, delivery_id: str, payload: dict[str, Any]
    ) -> tuple[str, ScanJob | None, bool]:
        repository_payload = payload.get("repository", {})
        if not isinstance(repository_payload, dict):
            raise ValueError("GitHub webhook repository is missing")
        owner_payload = repository_payload.get("owner", {})
        organization_id = str(
            (payload.get("organization") or {}).get("login")
            or (owner_payload.get("login") if isinstance(owner_payload, dict) else "")
        )
        if not organization_id:
            raise ValueError("GitHub webhook organization could not be determined")
        payload_hash = hashlib.sha256(
            _stable_payload_bytes(payload)
        ).hexdigest()
        if not self.store.record_webhook_delivery(
            delivery_id, organization_id, event_type, payload_hash
        ):
            return organization_id, None, True
        if event_type == "ping":
            return organization_id, None, False

        repository, ref, commit_sha = self._webhook_target(event_type, payload)
        if repository is None:
            self._audit(
                organization_id,
                "github.webhook.ignored",
                delivery_id,
                "success",
                {"event_type": event_type},
            )
            return organization_id, None, False
        existing = next(
            (
                item
                for item in self.store.list_registrations(organization_id, 500)
                if item.external_id == repository.external_id
            ),
            None,
        )
        registration = self._registration(
            organization_id, repository, 1440, existing
        )
        self.store.save_registration(registration)
        job, created = self._enqueue(
            registration,
            ref=ref,
            commit_sha=commit_sha,
            trigger=f"github_webhook:{event_type}",
            dedup_suffix=delivery_id,
            delivery_id=delivery_id,
        )
        self._audit(
            organization_id,
            "github.webhook.accepted",
            delivery_id,
            "success",
            {"event_type": event_type, "job_id": job.id, "created": created},
        )
        return organization_id, job, not created

    async def enqueue_due(self, limit: int = 100) -> int:
        registrations = self.store.due_registrations(limit)
        now = datetime.now(UTC)
        for registration in registrations:
            suffix = registration.next_scan_at.strftime("%Y%m%d%H%M")
            self._enqueue(
                registration,
                ref=registration.default_branch,
                commit_sha=None,
                trigger="scheduled_rescan",
                dedup_suffix=suffix,
            )
            registration.next_scan_at = now + timedelta(
                minutes=registration.rescan_interval_minutes
            )
            registration.updated_at = now
            self.store.save_registration(registration)
        return len(registrations)

    async def process_pending(
        self, limit: int = 1, organization_id: str | None = None
    ) -> list[ScanJob]:
        processed: list[ScanJob] = []
        async with self._processing_lock:
            for _ in range(max(1, min(limit, 100))):
                job = self.store.claim_next_job(organization_id)
                if job is None:
                    break
                processed.append(await self._process(job))
        return processed

    def retry_failed(self, job_id: str, organization_id: str) -> ScanJob:
        job = self.store.get_job(job_id, organization_id)
        if job is None:
            raise LookupError("Automation job not found")
        if job.status is not JobStatus.FAILED:
            raise ValueError("Only a failed automation job can be retried")
        job.status = JobStatus.QUEUED
        job.attempts = 0
        job.scheduled_at = datetime.now(UTC)
        job.error = None
        self.store.save_job(job)
        self._audit(
            organization_id,
            "automation.job.manual_retry",
            job.id,
            "success",
            {"max_attempts": job.max_attempts},
        )
        return job

    async def _process(self, job: ScanJob) -> ScanJob:
        try:
            synced = await self.provider.sync_repository(
                job.remote_full_name, job.commit_sha or job.ref
            )
            job.repository_path = str(synced.path)
            job.commit_sha = synced.commit_sha
            if synced.skipped_entries:
                job.sync_warnings = [
                    f"Skipped {len(synced.skipped_entries)} symbolic or hard-link archive entries."
                ]
            previous = next(
                (
                    report
                    for report in self.store.list_scans(job.organization_id, 500)
                    if report.repository_name == job.remote_full_name
                    and report.commit_sha == synced.commit_sha
                    and report.status.value == "completed"
                ),
                None,
            )
            if previous:
                job.scan_id = previous.id
            else:
                scan_request = ScanRequest(
                    repository_path=str(synced.path),
                    organization_id=job.organization_id,
                    repository_name=job.remote_full_name,
                    commit_sha=synced.commit_sha,
                    internet_exposed=job.internet_exposed,
                    business_criticality=job.business_criticality,
                    generate_candidates=job.generate_candidates,
                    run_simulation=job.run_simulation,
                )
                report = await to_thread.run_sync(
                    _run_workflow_in_worker_thread, self.workflow, scan_request
                )
                job.scan_id = report.id
                if report.status.value != "completed":
                    raise RuntimeError(report.errors[0] if report.errors else "Scan failed")
                if job.sync_warnings:
                    report.warnings.extend(job.sync_warnings)
                    self.store.save_scan(report)
            job.status = JobStatus.COMPLETED
            job.error = None
            registration = self.store.get_registration(
                job.repository_id, job.organization_id
            )
            if registration:
                registration.local_path = str(synced.path)
                registration.last_commit_sha = synced.commit_sha
                registration.last_scan_id = job.scan_id
                registration.next_scan_at = datetime.now(UTC) + timedelta(
                    minutes=registration.rescan_interval_minutes
                )
                registration.updated_at = datetime.now(UTC)
                self.store.save_registration(registration)
            self._audit(
                job.organization_id,
                "automation.job.completed",
                job.id,
                "success",
                {"scan_id": job.scan_id, "commit_sha": job.commit_sha},
            )
        except Exception as exc:  # every claimed job must reach a durable terminal/retry state
            job.error = f"{type(exc).__name__}: {str(exc)[:240]}"
            if job.attempts < job.max_attempts:
                job.status = JobStatus.QUEUED
                job.scheduled_at = datetime.now(UTC) + timedelta(
                    seconds=min(300, 5 * (2 ** max(0, job.attempts - 1)))
                )
            else:
                job.status = JobStatus.FAILED
            self._audit(
                job.organization_id,
                (
                    "automation.job.retry"
                    if job.status is JobStatus.QUEUED
                    else "automation.job.failed"
                ),
                job.id,
                "failure",
                {"attempts": job.attempts, "error_type": type(exc).__name__},
            )
        self.store.save_job(job)
        return job

    async def start(self) -> None:
        if self._worker_task and not self._worker_task.done():
            return
        self.store.recover_running_jobs()
        self._worker_task = asyncio.create_task(self._worker_loop())

    async def stop(self) -> None:
        if self._worker_task is None:
            return
        self._worker_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._worker_task
        self._worker_task = None

    async def _worker_loop(self) -> None:
        while True:
            try:
                await self.enqueue_due(100)
                await self.process_pending(1)
            except Exception as exc:  # worker isolation: retain loop and audit the failure
                self._audit(
                    "system",
                    "automation.worker.error",
                    "github-worker",
                    "failure",
                    {"error_type": type(exc).__name__},
                )
            await asyncio.sleep(self.settings.automation_poll_seconds)

    def _enqueue(
        self,
        registration: RepositoryRegistration,
        *,
        ref: str,
        commit_sha: str | None,
        trigger: str,
        dedup_suffix: str,
        delivery_id: str | None = None,
        internet_exposed: bool = False,
        business_criticality: float = 0.5,
        generate_candidates: bool = True,
        run_simulation: bool = False,
    ) -> tuple[ScanJob, bool]:
        job = ScanJob(
            organization_id=registration.organization_id,
            repository_id=registration.id,
            repository_name=registration.full_name.rsplit("/", 1)[-1],
            remote_full_name=registration.full_name,
            ref=ref,
            commit_sha=commit_sha,
            trigger=trigger,
            delivery_id=delivery_id,
            dedup_key=(
                f"github:{registration.organization_id}:{registration.full_name}:"
                f"{trigger}:{dedup_suffix}"
            ),
            internet_exposed=internet_exposed,
            business_criticality=business_criticality,
            generate_candidates=generate_candidates,
            run_simulation=run_simulation,
        )
        return self.store.enqueue_job(job)

    @staticmethod
    def _registration(
        organization_id: str,
        repository: GitHubRepository,
        interval: int,
        existing: RepositoryRegistration | None,
    ) -> RepositoryRegistration:
        now = datetime.now(UTC)
        values: dict[str, Any] = {
            "organization_id": organization_id,
            "external_id": repository.external_id,
            "full_name": repository.full_name,
            "default_branch": repository.default_branch,
            "private": repository.private,
            "archived": repository.archived,
            "html_url": repository.html_url,
            "local_path": existing.local_path if existing else None,
            "last_commit_sha": existing.last_commit_sha if existing else None,
            "last_scan_id": existing.last_scan_id if existing else None,
            "rescan_interval_minutes": interval,
            "next_scan_at": (
                existing.next_scan_at
                if existing
                else now + timedelta(minutes=interval)
            ),
            "updated_at": now,
        }
        if existing:
            values["id"] = existing.id
        return RepositoryRegistration(**values)

    @staticmethod
    def _webhook_target(
        event_type: str, payload: dict[str, Any]
    ) -> tuple[GitHubRepository | None, str, str | None]:
        repository_payload = payload.get("repository", {})
        if event_type == "push":
            commit_sha = str(payload.get("after") or "")
            if not commit_sha or set(commit_sha) == {"0"}:
                return None, "", None
            repository = GitHubProvider._repository(repository_payload)
            return repository, commit_sha, commit_sha
        if event_type == "pull_request":
            pull_request = payload.get("pull_request", {})
            head = pull_request.get("head", {}) if isinstance(pull_request, dict) else {}
            head_repository = head.get("repo") if isinstance(head, dict) else None
            head_sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
            if isinstance(head_repository, dict) and head_sha:
                return GitHubProvider._repository(head_repository), head_sha, head_sha
        return None, "", None

    def _audit(
        self,
        organization_id: str,
        action: str,
        resource_id: str,
        outcome: str,
        details: dict[str, Any],
    ) -> None:
        self.store.audit(
            AuditEvent(
                organization_id=organization_id,
                action=action,
                actor="github-automation",
                resource_type="automation",
                resource_id=resource_id,
                outcome=outcome,
                details=details,
            )
        )


def verify_github_signature(secret: str, body: bytes, signature: str) -> bool:
    if not secret or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def _stable_payload_bytes(payload: dict[str, Any]) -> bytes:
    import json

    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _run_workflow_in_worker_thread(
    workflow: ScanWorkflow, request: ScanRequest
) -> ScanReport:
    return asyncio.run(workflow.run(request))
