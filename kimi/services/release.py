from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from kimi.domain import ReleaseRecord


class GitHubReleaseProvider:
    """Uses a separately configured write credential for evidence-gated releases."""

    def __init__(
        self,
        *,
        api_url: str,
        token: str,
        enabled: bool,
        timeout_seconds: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.enabled = enabled
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    @property
    def configured(self) -> bool:
        return self.enabled and bool(self.api_url and self.token)

    def health(self) -> dict[str, Any]:
        return {
            "provider": "github-write-api",
            "enabled": self.enabled,
            "configured": self.configured,
            "credential_boundary": "separate_write_token",
        }

    async def create_pull_request(
        self,
        *,
        repository: str,
        base_branch: str,
        head_branch: str,
        artifacts: dict[str, str],
        title: str,
        body: str,
    ) -> dict[str, Any]:
        if not self.configured:
            raise RuntimeError("GitHub write provider is not configured")
        if not artifacts:
            raise ValueError("A validated release artifact is required")
        base = f"{self.api_url}/repos/{repository}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self.transport,
            follow_redirects=False,
            headers=headers,
        ) as client:
            ref = await self._request(
                client,
                "GET",
                f"{base}/git/ref/heads/{quote(base_branch, safe='/')}",
            )
            base_sha = str(ref["object"]["sha"])
            commit = await self._request(client, "GET", f"{base}/git/commits/{base_sha}")
            base_tree = str(commit["tree"]["sha"])
            tree_entries = []
            for path, content in sorted(artifacts.items()):
                blob = await self._request(
                    client,
                    "POST",
                    f"{base}/git/blobs",
                    {"content": content, "encoding": "utf-8"},
                )
                tree_entries.append(
                    {"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]}
                )
            tree = await self._request(
                client,
                "POST",
                f"{base}/git/trees",
                {"base_tree": base_tree, "tree": tree_entries},
            )
            new_commit = await self._request(
                client,
                "POST",
                f"{base}/git/commits",
                {
                    "message": title,
                    "tree": tree["sha"],
                    "parents": [base_sha],
                },
            )
            await self._request(
                client,
                "POST",
                f"{base}/git/refs",
                {"ref": f"refs/heads/{head_branch}", "sha": new_commit["sha"]},
            )
            pull = await self._request(
                client,
                "POST",
                f"{base}/pulls",
                {
                    "title": title,
                    "body": body,
                    "head": head_branch,
                    "base": base_branch,
                    "draft": False,
                },
            )
        return {
            "number": int(pull["number"]),
            "url": str(pull["html_url"]),
            "head_sha": str(new_commit["sha"]),
            "base_sha": base_sha,
            "files": sorted(artifacts),
        }

    async def merge(self, release: ReleaseRecord, expected_head_sha: str | None) -> dict:
        if not self.configured:
            raise RuntimeError("GitHub write provider is not configured")
        if release.pull_request_number is None:
            raise ValueError("Release has no pull request")
        url = (
            f"{self.api_url}/repos/{release.repository_full_name}/pulls/"
            f"{release.pull_request_number}/merge"
        )
        payload: dict[str, Any] = {
            "commit_title": f"KIMI validated remediation {release.candidate_id}",
            "merge_method": "squash",
        }
        if expected_head_sha:
            payload["sha"] = expected_head_sha
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self.transport,
            follow_redirects=False,
            headers=headers,
        ) as client:
            result = await self._request(client, "PUT", url, payload)
        return {
            "merged": bool(result.get("merged")),
            "message": str(result.get("message", "")),
            "sha": result.get("sha"),
        }

    @staticmethod
    async def _request(
        client: httpx.AsyncClient,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = await client.request(method, url, json=payload)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("GitHub returned a non-object response")
        return data


def new_release_record(
    *,
    organization_id: str,
    scan_id: str,
    candidate_id: str,
    repository: str,
    base_branch: str,
    head_branch: str,
    requires_human: bool,
    provider_result: dict[str, Any],
) -> ReleaseRecord:
    return ReleaseRecord(
        organization_id=organization_id,
        scan_id=scan_id,
        candidate_id=candidate_id,
        repository_full_name=repository,
        base_branch=base_branch,
        head_branch=head_branch,
        pull_request_number=provider_result["number"],
        pull_request_url=provider_result["url"],
        head_sha=provider_result["head_sha"],
        status="pull_request_open",
        requires_human=requires_human,
        details={
            "base_sha": provider_result["base_sha"],
            "files": provider_result["files"],
            "evidence_gate": "passed",
        },
        updated_at=datetime.now(UTC),
    )
