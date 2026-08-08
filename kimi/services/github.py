from __future__ import annotations

import io
import re
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx


class GitHubProviderError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class GitHubRepository:
    external_id: str
    full_name: str
    name: str
    default_branch: str
    private: bool
    archived: bool
    html_url: str


@dataclass(frozen=True, slots=True)
class SyncedRepository:
    path: Path
    commit_sha: str
    reused: bool
    skipped_entries: tuple[str, ...] = ()


class GitHubProvider:
    """Read-only GitHub repository inventory and bounded archive synchronization."""

    def __init__(
        self,
        api_url: str,
        token: str,
        sync_root: Path,
        *,
        max_archive_bytes: int = 50 * 1024 * 1024,
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.sync_root = sync_root.resolve()
        self.max_archive_bytes = max_archive_bytes
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    async def discover(
        self,
        owner: str,
        *,
        names: set[str] | None = None,
        include_archived: bool = False,
        limit: int = 100,
    ) -> tuple[list[GitHubRepository], dict[str, Any]]:
        owner = _safe_slug(owner, "GitHub owner")
        repositories: list[GitHubRepository] = []
        page = 1
        last_response: httpx.Response | None = None
        try:
            async with self._client() as client:
                while len(repositories) < limit:
                    response = await client.get(
                        f"{self.api_url}/orgs/{owner}/repos",
                        params={
                            "type": "all",
                            "sort": "full_name",
                            "direction": "asc",
                            "per_page": 100,
                            "page": page,
                        },
                    )
                    response.raise_for_status()
                    last_response = response
                    payload = response.json()
                    if not isinstance(payload, list):
                        raise GitHubProviderError("GitHub repository response was not a list")
                    for item in payload:
                        repository = self._repository(item)
                        if names and repository.name.lower() not in names:
                            continue
                        if repository.archived and not include_archived:
                            continue
                        repositories.append(repository)
                        if len(repositories) >= limit:
                            break
                    if len(payload) < 100:
                        break
                    page += 1
        except (httpx.HTTPError, ValueError) as exc:
            if isinstance(exc, GitHubProviderError):
                raise
            raise GitHubProviderError(f"GitHub discovery failed: {type(exc).__name__}") from exc
        status = {
            "provider": "GitHub REST API",
            "authenticated": bool(self.token),
            "visibility": "installation_or_token_scope" if self.token else "public_only",
            "repositories": len(repositories),
            "pages": page,
            "rate_limit_remaining": _int_header(last_response, "x-ratelimit-remaining"),
            "rate_limit_limit": _int_header(last_response, "x-ratelimit-limit"),
        }
        return repositories, status

    async def repository_from_url(
        self, repository_url: str
    ) -> tuple[GitHubRepository, dict[str, Any]]:
        full_name = parse_github_repository_url(repository_url)
        try:
            async with self._client() as client:
                response = await client.get(f"{self.api_url}/repos/{full_name}")
                response.raise_for_status()
                repository = self._repository(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            if isinstance(exc, GitHubProviderError):
                raise
            raise GitHubProviderError(
                f"GitHub repository lookup failed: {type(exc).__name__}"
            ) from exc
        if repository.full_name.lower() != full_name.lower():
            raise GitHubProviderError("GitHub returned a different repository identity")
        return repository, {
            "provider": "GitHub REST API",
            "authenticated": bool(self.token),
            "visibility": "installation_or_token_scope" if self.token else "public_only",
            "repository": repository.full_name,
            "rate_limit_remaining": _int_header(response, "x-ratelimit-remaining"),
            "rate_limit_limit": _int_header(response, "x-ratelimit-limit"),
        }

    async def sync_repository(
        self, full_name: str, ref: str
    ) -> SyncedRepository:
        owner, separator, name = full_name.partition("/")
        if not separator:
            raise GitHubProviderError("GitHub repository must use owner/name format")
        owner = _safe_slug(owner, "repository owner")
        name = _safe_slug(name, "repository name")
        safe_ref = ref.strip()
        if not safe_ref or len(safe_ref) > 200 or any(char in safe_ref for char in "\r\n\0"):
            raise GitHubProviderError("GitHub ref is invalid")
        encoded_ref = quote(safe_ref, safe="")
        try:
            async with self._client() as client:
                commit_sha = safe_ref.lower()
                if not _is_sha(safe_ref):
                    commit_response = await client.get(
                        f"{self.api_url}/repos/{owner}/{name}/commits/{encoded_ref}"
                    )
                    commit_response.raise_for_status()
                    commit_payload = commit_response.json()
                    commit_sha = (
                        str(commit_payload.get("sha") or "")
                        if isinstance(commit_payload, dict)
                        else ""
                    )
                    if not _is_sha(commit_sha):
                        raise GitHubProviderError(
                            "GitHub did not resolve the ref to a full commit SHA"
                        )
                response = await client.get(
                    f"{self.api_url}/repos/{owner}/{name}/tarball/{commit_sha}"
                )
                response.raise_for_status()
        except (httpx.HTTPError, ValueError) as exc:
            if isinstance(exc, GitHubProviderError):
                raise
            raise GitHubProviderError(f"GitHub archive sync failed: {type(exc).__name__}") from exc
        content_length = int(response.headers.get("content-length", "0") or 0)
        if (
            content_length > self.max_archive_bytes
            or len(response.content) > self.max_archive_bytes
        ):
            raise GitHubProviderError("GitHub repository archive exceeds the byte limit")
        return self._extract_archive(owner, name, commit_sha, response.content)

    def _extract_archive(
        self, owner: str, name: str, ref: str, content: bytes
    ) -> SyncedRepository:
        try:
            archive = tarfile.open(  # noqa: SIM115 - errors are normalized below
                fileobj=io.BytesIO(content), mode="r:gz"
            )
        except tarfile.TarError as exc:
            raise GitHubProviderError("GitHub returned an invalid repository archive") from exc
        with archive:
            members = archive.getmembers()
            if not members:
                raise GitHubProviderError("GitHub repository archive is empty")
            roots = {
                Path(member.name).parts[0]
                for member in members
                if Path(member.name).parts
            }
            if len(roots) != 1:
                raise GitHubProviderError("GitHub repository archive has multiple roots")
            archive_root = next(iter(roots))
            parsed_sha = _archive_sha(archive_root)
            commit_sha = ref.lower() if _is_sha(ref) else parsed_sha
            if not commit_sha:
                raise GitHubProviderError("GitHub archive did not identify its commit")
            destination = self.sync_root / owner / name / commit_sha
            if destination.is_dir():
                return SyncedRepository(destination, commit_sha, True)
            destination.parent.mkdir(parents=True, exist_ok=True)
            file_count = 0
            expanded_bytes = 0
            skipped_entries: list[str] = []
            with tempfile.TemporaryDirectory(
                prefix="kimi-github-", dir=self.sync_root
            ) as temporary:
                extracted = Path(temporary) / "repository"
                extracted.mkdir()
                for member in members:
                    parts = Path(member.name).parts
                    relative_parts = parts[1:]
                    if not relative_parts:
                        continue
                    if member.issym() or member.islnk():
                        skipped_entries.append(member.name)
                        continue
                    if member.isdev():
                        raise GitHubProviderError(
                            "GitHub archive contains unsupported device files"
                        )
                    target = (extracted.joinpath(*relative_parts)).resolve()
                    try:
                        target.relative_to(extracted.resolve())
                    except ValueError as exc:
                        raise GitHubProviderError(
                            "GitHub archive path escapes the synchronization root"
                        ) from exc
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    if not member.isfile():
                        continue
                    file_count += 1
                    expanded_bytes += max(0, member.size)
                    if file_count > 10_000 or expanded_bytes > self.max_archive_bytes * 4:
                        raise GitHubProviderError(
                            "Expanded GitHub repository exceeds synchronization limits"
                        )
                    source = archive.extractfile(member)
                    if source is None:
                        raise GitHubProviderError("GitHub archive file could not be read")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with source, target.open("wb") as output:
                        shutil.copyfileobj(source, output)
                shutil.copytree(extracted, destination)
        return SyncedRepository(
            destination,
            commit_sha,
            False,
            tuple(skipped_entries[:100]),
        )

    def _client(self) -> httpx.AsyncClient:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "KIMI-Supply-Chain-Scanner",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return httpx.AsyncClient(
            headers=headers,
            timeout=self.timeout_seconds,
            follow_redirects=True,
            transport=self.transport,
        )

    @staticmethod
    def _repository(item: Any) -> GitHubRepository:
        if not isinstance(item, dict) or not item.get("id") or not item.get("full_name"):
            raise GitHubProviderError("GitHub repository record is incomplete")
        return GitHubRepository(
            external_id=str(item["id"]),
            full_name=str(item["full_name"]),
            name=str(item.get("name") or str(item["full_name"]).rsplit("/", 1)[-1]),
            default_branch=str(item.get("default_branch") or "main"),
            private=bool(item.get("private")),
            archived=bool(item.get("archived")),
            html_url=str(item.get("html_url") or ""),
        )


def _safe_slug(value: str, label: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", value):
        raise GitHubProviderError(f"{label} is invalid")
    return value


def parse_github_repository_url(repository_url: str) -> str:
    value = repository_url.strip()
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise GitHubProviderError("GitHub repository URL is invalid") from exc
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
        raise GitHubProviderError("Repository URL must use https://github.com/owner/repository")
    if parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment:
        raise GitHubProviderError(
            "GitHub repository URL must not contain credentials, ports, query, or fragment"
        )
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 2:
        raise GitHubProviderError("GitHub repository URL must identify exactly one repository")
    owner = _safe_slug(parts[0], "repository owner")
    name = parts[1]
    if name.endswith(".git"):
        name = name[:-4]
    name = _safe_slug(name, "repository name")
    return f"{owner}/{name}"


def _is_sha(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value))


def _archive_sha(root: str) -> str:
    match = re.search(r"-([0-9a-fA-F]{7,64})$", root)
    return match.group(1).lower() if match else ""


def _int_header(response: httpx.Response | None, name: str) -> int | None:
    if response is None:
        return None
    try:
        return int(response.headers[name])
    except (KeyError, ValueError):
        return None
