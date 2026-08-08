from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from kimi.domain import PatchCandidate


class PackageRegistryVerifier:
    """Confirms remediation targets against authoritative public registries."""

    def __init__(
        self,
        enabled: bool = True,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        scorecard_url: str | None = None,
        socket_url: str | None = None,
        socket_api_key: str | None = None,
    ) -> None:
        self.enabled = enabled
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.scorecard_url = scorecard_url
        self.socket_url = socket_url
        self.socket_api_key = socket_api_key

    async def verify_all(self, candidates: list[PatchCandidate]) -> dict[str, Any]:
        if not candidates:
            return self._summary([], "no_candidates")
        if not self.enabled:
            for candidate in candidates:
                candidate.registry_evidence = {
                    "status": "disabled",
                    "source": "package-registry-verifier",
                }
            return self._summary(candidates, "disabled")

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=True,
            transport=self.transport,
        ) as client:
            # Stay compatible with every async backend supported by pytest-anyio/FastAPI.
            # asyncio.gather fails when the application is exercised under Trio.
            for candidate in candidates:
                await self._verify(client, candidate)
            if self.scorecard_url:
                await self._enrich_scorecards(client, candidates)
            if self.socket_url:
                await self._enrich_socket_scores(client, candidates)
        return self._summary(candidates, "completed")

    async def _enrich_scorecards(
        self, client: httpx.AsyncClient, candidates: list[PatchCandidate]
    ) -> None:
        cache: dict[str, dict[str, Any]] = {}
        for candidate in candidates:
            evidence = candidate.registry_evidence
            project = github_project(str(evidence.get("repository_url", "")))
            if not project or evidence.get("status") != "verified":
                continue
            if project not in cache:
                try:
                    response = await client.get(
                        f"{self.scorecard_url.rstrip('/')}/{project}"
                    )
                    if response.status_code == 404:
                        cache[project] = {
                            "status": "not_found",
                            "source": "OpenSSF Scorecard REST API",
                        }
                    else:
                        response.raise_for_status()
                        payload = response.json()
                        checks = payload.get("checks", [])
                        cache[project] = {
                            "status": "available",
                            "source": "OpenSSF Scorecard REST API",
                            "project": project,
                            "score": payload.get("score"),
                            "date": payload.get("date"),
                            "commit": payload.get("repo", {}).get("commit")
                            if isinstance(payload.get("repo"), dict)
                            else None,
                            "checks": {
                                str(item.get("name")): item.get("score")
                                for item in checks
                                if isinstance(item, dict) and item.get("name")
                            },
                            "interpretation": "heuristic_external_signal",
                        }
                except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                    cache[project] = {
                        "status": "unavailable",
                        "source": "OpenSSF Scorecard REST API",
                        "error_type": type(exc).__name__,
                    }
            evidence["openssf_scorecard"] = cache[project]

    async def _enrich_socket_scores(
        self, client: httpx.AsyncClient, candidates: list[PatchCandidate]
    ) -> None:
        if not self.socket_api_key:
            for candidate in candidates:
                evidence = candidate.registry_evidence
                if evidence.get("status") != "verified":
                    continue
                intent = parse_intent(candidate.patch)
                if intent.get("ecosystem", "").lower() != "npm":
                    continue
                evidence["socket_package_health"] = {
                    "status": "unconfigured",
                    "source": "Socket.dev npm package score API",
                    "reason": "Set KIMI_SOCKET_API_KEY to enable Socket.dev enrichment.",
                }
            return
        cache: dict[tuple[str, str], dict[str, Any]] = {}
        for candidate in candidates:
            evidence = candidate.registry_evidence
            if evidence.get("status") != "verified":
                continue
            intent = parse_intent(candidate.patch)
            ecosystem = intent.get("ecosystem", "").lower()
            if ecosystem != "npm":
                continue
            package = str(evidence.get("package") or "")
            version = str(evidence.get("resolved_version") or "")
            if not package or not version:
                continue
            key = (package, version)
            if key not in cache:
                cache[key] = await self._fetch_socket_score(client, package, version)
            evidence["socket_package_health"] = cache[key]

    async def _fetch_socket_score(
        self, client: httpx.AsyncClient, package: str, version: str
    ) -> dict[str, Any]:
        encoded_name = quote(package, safe="")
        encoded_version = quote(version, safe="")
        try:
            response = await client.get(
                f"{self.socket_url.rstrip('/')}/npm/{encoded_name}/{encoded_version}/score",
                headers={"Authorization": f"Bearer {self.socket_api_key}"},
            )
            if response.status_code == 404:
                return {"status": "not_found", "source": "Socket.dev npm package score API"}
            if response.status_code == 401:
                return {
                    "status": "unauthorized",
                    "source": "Socket.dev npm package score API",
                    "reason": "Socket.dev rejected the configured API key.",
                }
            response.raise_for_status()
            payload = response.json()
            supply_chain = payload.get("supplyChainRisk", {})
            return {
                "status": "available",
                "source": "Socket.dev npm package score API",
                "overall_score": payload.get("overall")
                if isinstance(payload.get("overall"), (int, float))
                else None,
                "supply_chain_risk_score": supply_chain.get("score")
                if isinstance(supply_chain, dict)
                else None,
                "vulnerability_score": (payload.get("vulnerability") or {}).get("score")
                if isinstance(payload.get("vulnerability"), dict)
                else None,
                "maintenance_score": (payload.get("maintenance") or {}).get("score")
                if isinstance(payload.get("maintenance"), dict)
                else None,
                "quality_score": (payload.get("quality") or {}).get("score")
                if isinstance(payload.get("quality"), dict)
                else None,
                "license_score": (payload.get("license") or {}).get("score")
                if isinstance(payload.get("license"), dict)
                else None,
                "interpretation": "heuristic_external_signal",
            }
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            return {
                "status": "unavailable",
                "source": "Socket.dev npm package score API",
                "error_type": type(exc).__name__,
            }

    async def _verify(self, client: httpx.AsyncClient, candidate: PatchCandidate) -> None:
        intent = parse_intent(candidate.patch)
        action = intent.get("action", "")
        if action == "remove":
            candidate.registry_evidence = {
                "status": "not_applicable",
                "source": "package-registry-verifier",
                "reason": "Removal candidates do not introduce a target artifact.",
            }
            return
        ecosystem = intent.get("ecosystem", "").lower()
        package = candidate.replacement_package or intent.get("package", "")
        version = None if candidate.replacement_package else candidate.target_version
        request = registry_request(ecosystem, package, version)
        if request is None:
            candidate.registry_evidence = {
                "status": "unsupported",
                "source": "package-registry-verifier",
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
            }
            return
        url, params, source = request
        try:
            response = await client.get(url, params=params)
            if response.status_code == 404:
                candidate.registry_evidence = {
                    "status": "not_found",
                    "source": source,
                    "package": package,
                    "version": version or "latest",
                }
                return
            response.raise_for_status()
            payload = response.json()
            metadata = registry_metadata(ecosystem, payload, version)
            candidate.registry_evidence = {
                "status": "verified",
                "source": source,
                "package": package,
                "requested_version": version or "latest",
                **metadata,
            }
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            candidate.registry_evidence = {
                "status": "unavailable",
                "source": source,
                "package": package,
                "version": version or "latest",
                "error_type": type(exc).__name__,
            }

    @staticmethod
    def _summary(candidates: list[PatchCandidate], status: str) -> dict[str, Any]:
        evidence = [item.registry_evidence.get("status") for item in candidates]
        scorecards = [
            item.registry_evidence.get("openssf_scorecard", {}).get("status")
            for item in candidates
            if item.registry_evidence.get("openssf_scorecard")
        ]
        socket_scores = [
            item.registry_evidence.get("socket_package_health", {}).get("status")
            for item in candidates
            if item.registry_evidence.get("socket_package_health")
        ]
        return {
            "provider": "authoritative-package-registries",
            "enabled": status != "disabled",
            "status": status,
            "candidates": len(candidates),
            "verified": evidence.count("verified"),
            "not_applicable": evidence.count("not_applicable"),
            "not_found": evidence.count("not_found"),
            "unavailable": evidence.count("unavailable"),
            "unsupported": evidence.count("unsupported"),
            "scorecard_available": scorecards.count("available"),
            "scorecard_not_found": scorecards.count("not_found"),
            "scorecard_unavailable": scorecards.count("unavailable"),
            "socket_available": socket_scores.count("available"),
            "socket_not_found": socket_scores.count("not_found"),
            "socket_unavailable": socket_scores.count("unavailable"),
        }


def parse_intent(patch: str | None) -> dict[str, str]:
    intent: dict[str, str] = {}
    for line in (patch or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            intent[key] = value.strip()
    return intent


def registry_request(
    ecosystem: str, package: str, version: str | None
) -> tuple[str, dict[str, str] | None, str] | None:
    encoded_name = quote(package, safe="")
    encoded_version = quote(version, safe="") if version else ""
    if ecosystem == "npm":
        suffix = f"/{encoded_version}" if encoded_version else "/latest"
        return f"https://registry.npmjs.org/{encoded_name}{suffix}", None, "npm-registry"
    if ecosystem == "pypi":
        suffix = f"/{encoded_version}/json" if encoded_version else "/json"
        return f"https://pypi.org/pypi/{encoded_name}{suffix}", None, "PyPI"
    if ecosystem == "crates.io" and version:
        return (
            f"https://crates.io/api/v1/crates/{encoded_name}/{encoded_version}",
            None,
            "crates.io",
        )
    if ecosystem == "rubygems" and version:
        return (
            f"https://rubygems.org/api/v2/rubygems/{encoded_name}/versions/"
            f"{encoded_version}.json",
            None,
            "RubyGems",
        )
    if ecosystem == "maven" and version and ":" in package:
        group, artifact = package.split(":", 1)
        return (
            "https://search.maven.org/solrsearch/select",
            {
                "q": f'g:"{group}" AND a:"{artifact}" AND v:"{version}"',
                "rows": "1",
                "wt": "json",
            },
            "Maven Central",
        )
    return None


def registry_metadata(ecosystem: str, payload: dict, requested: str | None) -> dict[str, Any]:
    if ecosystem == "npm":
        distribution = payload.get("dist", {})
        maintainers = payload.get("maintainers", [])
        return {
            "resolved_version": str(payload.get("version", requested or "unknown")),
            "license": payload.get("license") or "unknown",
            "repository_url": _repository_url(payload.get("repository")),
            "publisher_count": len(maintainers) if isinstance(maintainers, list) else 0,
            "deprecated": bool(payload.get("deprecated")),
            "artifact_integrity": (
                distribution.get("integrity") or distribution.get("shasum") or ""
                if isinstance(distribution, dict)
                else ""
            ),
        }
    if ecosystem == "pypi":
        info = payload.get("info", {})
        artifacts = payload.get("urls", [])
        artifact = next(
            (item for item in artifacts if isinstance(item, dict) and item.get("digests")),
            {},
        )
        digests = artifact.get("digests", {}) if isinstance(artifact, dict) else {}
        return {
            "resolved_version": str(info.get("version", requested or "unknown")),
            "license": info.get("license_expression") or info.get("license") or "unknown",
            "project_url": info.get("project_url") or "",
            "repository_url": _pypi_repository_url(info.get("project_urls")),
            "requires_python": info.get("requires_python") or "",
            "published_at": artifact.get("upload_time_iso_8601", ""),
            "yanked": bool(artifact.get("yanked", False)),
            "artifact_integrity": digests.get("sha256", "")
            if isinstance(digests, dict)
            else "",
        }
    if ecosystem == "crates.io":
        version = payload.get("version", {})
        crate = payload.get("crate", {})
        return {
            "resolved_version": str(version.get("num", requested or "unknown")),
            "license": version.get("license") or "unknown",
            "repository_url": crate.get("repository") or "",
            "published_at": version.get("created_at") or "",
            "downloads": int(version.get("downloads") or 0),
            "yanked": bool(version.get("yanked", False)),
            "artifact_integrity": version.get("checksum") or "",
        }
    if ecosystem == "rubygems":
        return {
            "resolved_version": str(payload.get("version", requested or "unknown")),
            "license": ", ".join(payload.get("licenses", [])) or "unknown",
            "repository_url": payload.get("source_code_uri") or payload.get("homepage_uri") or "",
            "published_at": payload.get("built_at") or payload.get("created_at") or "",
            "downloads": int(payload.get("downloads_count") or 0),
            "artifact_integrity": payload.get("sha") or "",
        }
    if ecosystem == "maven":
        documents = payload.get("response", {}).get("docs", [])
        if not documents:
            raise KeyError("Maven artifact version was not found")
        return {
            "resolved_version": str(documents[0].get("v", requested or "unknown")),
            "published_at_epoch_ms": int(documents[0].get("timestamp") or 0),
        }
    return {"resolved_version": requested or "unknown"}


def _repository_url(repository: Any) -> str:
    if isinstance(repository, str):
        return repository
    if isinstance(repository, dict):
        return str(repository.get("url") or "")
    return ""


def _pypi_repository_url(project_urls: Any) -> str:
    if not isinstance(project_urls, dict):
        return ""
    for label, url in project_urls.items():
        if any(term in str(label).lower() for term in ("source", "repository", "code")):
            return str(url)
    return ""


def github_project(repository_url: str) -> str | None:
    value = repository_url.strip()
    if value.startswith("git+"):
        value = value[4:]
    if value.startswith("git@github.com:"):
        value = "https://github.com/" + value.split(":", 1)[1]
    parsed = urlparse(value)
    if parsed.hostname not in {"github.com", "www.github.com"}:
        return None
    parts = [part for part in parsed.path.removesuffix(".git").split("/") if part]
    if len(parts) < 2:
        return None
    owner, repository = parts[0], parts[1]
    if not all(re.fullmatch(r"[A-Za-z0-9_.-]+", item) for item in (owner, repository)):
        return None
    return f"github.com/{owner}/{repository}"
