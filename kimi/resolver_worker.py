from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from kimi.domain import PatchCandidate
from kimi.twin_worker import _apply_npm, _apply_requirements, _parse_intent

WORKSPACE_ROOT = Path(os.getenv("KIMI_WORKSPACE_ROOT", "/workspace")).resolve()
SYNC_ROOT = Path(os.getenv("KIMI_GITHUB_SYNC_ROOT", "/sync")).resolve()
NPM_REGISTRY = os.getenv("KIMI_NPM_REGISTRY", "https://registry.npmjs.org")
PYPI_INDEX = os.getenv("KIMI_PYPI_INDEX", "https://pypi.org/simple")
COMMAND_TIMEOUT = max(10, int(os.getenv("KIMI_RESOLVER_TIMEOUT_SECONDS", "120")))
MAX_BUNDLE_BYTES = max(
    1_048_576, int(os.getenv("KIMI_RESOLVER_MAX_BUNDLE_BYTES", str(50 * 1024 * 1024)))
)

app = FastAPI(title="KIMI Controlled Dependency Resolver", docs_url=None, redoc_url=None)


class ResolutionRequest(BaseModel):
    repository_path: str
    candidate: PatchCandidate


class ResolutionResponse(BaseModel):
    status: str
    ecosystem: str
    bundle_base64: str = ""
    bundle_sha256: str = ""
    bundle_bytes: int = 0
    files: int = 0
    checks: dict[str, bool | str | float] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)


class ResolutionRejected(ValueError):
    pass


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "kimi-dependency-resolver",
        "execution": "package-managers-only",
    }


@app.post("/resolve", response_model=ResolutionResponse)
def resolve(request: ResolutionRequest) -> ResolutionResponse:
    source = _authorized_repository(request.repository_path)
    intent = _parse_intent(request.candidate.patch)
    ecosystem = intent.get("ecosystem", "").lower()
    logs = ["Started controlled dependency resolution."]
    checks: dict[str, bool | str | float] = {
        "repository_code_executed": False,
        "install_scripts": "disabled",
        "registry_policy": "allowlisted",
        "egress_proxy": "domain_allowlist",
        "source_builds": "disabled",
    }
    try:
        with tempfile.TemporaryDirectory(prefix="kimi-resolver-") as temporary:
            temporary_root = Path(temporary)
            bundle_root = temporary_root / "bundle"
            if ecosystem == "npm":
                _resolve_npm(source, bundle_root, intent, checks, logs, temporary_root)
            elif ecosystem == "pypi":
                _resolve_python(source, bundle_root, intent, checks, logs, temporary_root)
            else:
                return ResolutionResponse(
                    status="unsupported",
                    ecosystem=ecosystem,
                    checks=checks,
                    logs=[*logs, f"No controlled resolver is available for {ecosystem}."],
                )
            archive = temporary_root / "dependencies.tar.gz"
            file_count = _archive_bundle(bundle_root, archive)
            payload = archive.read_bytes()
            if len(payload) > MAX_BUNDLE_BYTES:
                raise ResolutionRejected("Resolved dependency bundle exceeds the byte limit")
            digest = hashlib.sha256(payload).hexdigest()
            checks["bundle_hash"] = "sha256"
            checks["dependency_resolution"] = True
            logs.append(
                f"Produced a {len(payload) / 1024 / 1024:.2f} MiB hash-verified bundle."
            )
            return ResolutionResponse(
                status="passed",
                ecosystem=ecosystem,
                bundle_base64=base64.b64encode(payload).decode("ascii"),
                bundle_sha256=digest,
                bundle_bytes=len(payload),
                files=file_count,
                checks=checks,
                logs=logs[-12:],
            )
    except (OSError, ResolutionRejected, subprocess.SubprocessError) as exc:
        checks["dependency_resolution"] = False
        logs.append(f"Resolution failed safely: {type(exc).__name__}: {str(exc)[:240]}")
        return ResolutionResponse(
            status="failed",
            ecosystem=ecosystem,
            checks=checks,
            logs=logs[-12:],
        )


def _authorized_repository(requested: str) -> Path:
    candidate = Path(requested).resolve()
    if not any(_within(candidate, root) for root in (WORKSPACE_ROOT, SYNC_ROOT)):
        raise HTTPException(403, "Repository is outside the resolver workspace")
    if not candidate.is_dir():
        raise HTTPException(404, "Repository is not available to the resolver")
    return candidate


def _within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _resolve_npm(
    source: Path,
    bundle_root: Path,
    intent: dict[str, str],
    checks: dict[str, bool | str | float],
    logs: list[str],
    temporary_root: Path,
) -> None:
    if intent.get("action") == "replace":
        raise ResolutionRejected("Replacement candidates require an explicitly pinned version")
    manifest = _source_manifest(source, intent["manifest"])
    project_source = manifest.parent
    package_json_source = project_source / "package.json"
    if not package_json_source.is_file():
        raise ResolutionRejected("npm resolution requires package.json beside the lockfile")
    relative_project = project_source.relative_to(source)
    project = bundle_root / relative_project
    project.mkdir(parents=True)
    shutil.copy2(package_json_source, project / "package.json")
    lock_source = project_source / "package-lock.json"
    if lock_source.is_file():
        shutil.copy2(lock_source, project / "package-lock.json")
        _validate_npm_lock(project / "package-lock.json")

    package_json = project / "package.json"
    _validate_npm_manifest(package_json)
    _apply_npm(package_json, intent)
    _validate_npm_manifest(package_json)
    npm = shutil.which("npm")
    if npm is None:
        raise ResolutionRejected("npm is unavailable in the resolver image")
    environment = _resolver_env(temporary_root)
    common = [
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        f"--registry={NPM_REGISTRY}",
    ]
    _run([npm, "install", "--package-lock-only", *common], project, environment, logs)
    _validate_npm_lock(project / "package-lock.json")
    _run([npm, "ci", *common], project, environment, logs)
    checks["package_manager"] = "npm"
    checks["lockfile_regenerated"] = True
    checks["lockfile_integrity_checked"] = True
    logs.append("npm dependency tree installed with lifecycle scripts disabled.")


def _resolve_python(
    source: Path,
    bundle_root: Path,
    intent: dict[str, str],
    checks: dict[str, bool | str | float],
    logs: list[str],
    temporary_root: Path,
) -> None:
    manifest = _source_manifest(source, intent["manifest"])
    if manifest.name != "requirements.txt":
        raise ResolutionRejected("Python resolution currently requires requirements.txt")
    relative_project = manifest.parent.relative_to(source)
    project = bundle_root / relative_project
    project.mkdir(parents=True)
    requirements = project / "requirements.txt"
    shutil.copy2(manifest, requirements)
    _validate_requirements(requirements)
    _apply_requirements(requirements, intent)
    _validate_requirements(requirements)
    dependencies = project / ".kimi-python-deps"
    environment = _resolver_env(temporary_root)
    command = [
        sys.executable,
        "-I",
        "-m",
        "pip",
        "install",
        "--isolated",
        "--disable-pip-version-check",
        "--no-input",
        "--only-binary=:all:",
        "--index-url",
        PYPI_INDEX,
        "--target",
        str(dependencies),
        "-r",
        str(requirements),
    ]
    _run(command, project, environment, logs)
    checks["package_manager"] = "pip"
    checks["binary_wheels_only"] = True
    logs.append("Python dependency tree installed from binary wheels only.")


def _source_manifest(source: Path, relative: str) -> Path:
    if not relative or Path(relative).is_absolute():
        raise ResolutionRejected("Manifest path must be relative")
    manifest = (source / relative).resolve()
    try:
        manifest.relative_to(source)
    except ValueError as exc:
        raise ResolutionRejected("Manifest path escapes the repository") from exc
    if not manifest.is_file():
        raise ResolutionRejected("Candidate manifest was not found")
    return manifest


def _validate_npm_manifest(path: Path) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    allowed = re.compile(r"^(?:latest|[v~^<>=*0-9xX|., +\-A-Za-z]+)$")
    allowed_name = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+$", re.IGNORECASE)
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        values = payload.get(field, {})
        if not isinstance(values, dict):
            raise ResolutionRejected(f"package.json {field} must be an object")
        for name, specification in values.items():
            text = str(specification).strip()
            lowered = text.lower()
            if (
                not isinstance(name, str)
                or not allowed_name.fullmatch(name)
                or not allowed.fullmatch(text)
                or any(
                    token in lowered
                    for token in ("http:", "https:", "git+", "file:", "link:", "workspace:")
                )
            ):
                raise ResolutionRejected(f"Non-registry npm dependency rejected: {name}")


def _validate_npm_lock(path: Path) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))

    def inspect(record: Any) -> None:
        if not isinstance(record, dict):
            return
        resolved = record.get("resolved")
        if resolved:
            registry_prefix = NPM_REGISTRY.rstrip("/") + "/"
            if not str(resolved).startswith(registry_prefix):
                raise ResolutionRejected("npm lockfile references a non-allowlisted registry")
            if not record.get("integrity"):
                raise ResolutionRejected("npm lockfile entry lacks artifact integrity")
        for field in ("dependencies", "packages"):
            children = record.get(field)
            if isinstance(children, dict):
                for child in children.values():
                    inspect(child)

    inspect(payload)


def _validate_requirements(path: Path) -> None:
    allowed = re.compile(
        r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+!\-]+$"
    )
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not allowed.fullmatch(line):
            raise ResolutionRejected(
                "Python requirements must be exact registry pins without URLs or options"
            )


def _run(
    command: list[str],
    cwd: Path,
    environment: dict[str, str],
    logs: list[str],
) -> None:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
            env=environment,
        )
    except subprocess.TimeoutExpired as exc:
        raise ResolutionRejected(
            f"Package-manager command exceeded {COMMAND_TIMEOUT} seconds"
        ) from exc
    output = (result.stdout + "\n" + result.stderr).strip().splitlines()
    logs.extend(item[:240] for item in output[-4:])
    if result.returncode:
        raise ResolutionRejected(
            f"Package-manager command failed with exit code {result.returncode}"
        )


def _resolver_env(temporary_root: Path) -> dict[str, str]:
    environment = {"PATH": os.environ.get("PATH", "")}
    for key in (
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ):
        if value := os.environ.get(key):
            environment[key] = value
    home = temporary_root / "home"
    cache = temporary_root / "npm-cache"
    home.mkdir(exist_ok=True)
    cache.mkdir(exist_ok=True)
    environment.update(
        {
            "HOME": str(home),
            "NPM_CONFIG_USERCONFIG": os.devnull,
            "NPM_CONFIG_CACHE": str(cache),
            "NPM_CONFIG_REGISTRY": NPM_REGISTRY,
            "NPM_CONFIG_IGNORE_SCRIPTS": "true",
            "NPM_CONFIG_AUDIT": "false",
            "NPM_CONFIG_FUND": "false",
            "PIP_INDEX_URL": PYPI_INDEX,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_INPUT": "1",
        }
    )
    if proxy := environment.get("HTTPS_PROXY") or environment.get("https_proxy"):
        environment["NPM_CONFIG_PROXY"] = proxy
        environment["NPM_CONFIG_HTTPS_PROXY"] = proxy
    return environment


def _archive_bundle(root: Path, archive: Path) -> int:
    files = [path for path in root.rglob("*") if path.is_file() or path.is_symlink()]
    with tarfile.open(archive, "w:gz", dereference=True) as bundle:
        for path in files:
            bundle.add(path, arcname=path.relative_to(root), recursive=False)
    return len(files)
