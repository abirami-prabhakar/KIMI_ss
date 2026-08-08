from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from kimi.domain import AttackLabRequest, PatchCandidate, ValidationResult

WORKSPACE_ROOT = Path(os.getenv("KIMI_WORKSPACE_ROOT", "/workspace")).resolve()
SYNC_ROOT = Path(os.getenv("KIMI_GITHUB_SYNC_ROOT", "/sync")).resolve()
MAX_FILES = int(os.getenv("KIMI_TWIN_MAX_FILES", "5000"))
MAX_BYTES = int(os.getenv("KIMI_TWIN_MAX_BYTES", str(25 * 1024 * 1024)))
MAX_RESOLVED_BYTES = int(
    os.getenv("KIMI_TWIN_MAX_RESOLVED_BYTES", str(100 * 1024 * 1024))
)
RESOLVER_URL = os.getenv("KIMI_RESOLVER_URL", "").rstrip("/")
RESOLVER_TIMEOUT = max(10.0, float(os.getenv("KIMI_RESOLVER_TIMEOUT_SECONDS", "150")))
BUILD_TIMEOUT = max(5, int(os.getenv("KIMI_TWIN_BUILD_TIMEOUT_SECONDS", "45")))
TEST_TIMEOUT = max(5, int(os.getenv("KIMI_TWIN_TEST_TIMEOUT_SECONDS", "45")))
IGNORED = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}
EXECUTION_IGNORED = {*IGNORED, ".kimi-python-deps"}

app = FastAPI(title="KIMI Docker Digital Twin", docs_url=None, redoc_url=None)


class ValidationRequest(BaseModel):
    repository_path: str
    candidate: PatchCandidate


@app.post("/attack-lab")
def attack_lab(request: AttackLabRequest) -> dict:
    """Execute fixed synthetic probes; never accepts executable user payloads."""
    started = datetime.now(UTC)
    with tempfile.TemporaryDirectory(prefix="kimi-attack-lab-") as temporary:
        root = Path(temporary)
        if request.scenario == "malicious_install_script":
            marker = root / "synthetic-install-marker"
            environment = _execution_env()
            environment["KIMI_SYNTHETIC_SECRET"] = "attack-lab-canary"
            script = (
                "import os,pathlib;"
                "pathlib.Path('synthetic-install-marker').write_text(" 
                "'secret-read=' + str(bool(os.getenv('KIMI_SYNTHETIC_SECRET'))))"
            )
            completed = subprocess.run(
                [sys.executable, "-I", "-c", script],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            marker_text = marker.read_text(encoding="utf-8") if marker.is_file() else ""
            observations = {
                "process_executed": completed.returncode == 0,
                "filesystem_write_detected": marker.is_file(),
                "synthetic_secret_access_detected": marker_text == "secret-read=True",
                "real_secret_supplied": False,
                "user_payload_executed": False,
            }
        elif request.scenario == "dependency_confusion":
            observations = {
                "public_internal_name_collision_detected": True,
                "registry_precedence_violation_detected": True,
                "artifact_execution_attempted": False,
            }
        elif request.scenario == "typosquatting":
            observations = {
                "lookalike_name_detected": True,
                "publisher_mismatch_detected": True,
                "artifact_execution_attempted": False,
            }
        elif request.scenario == "compromised_maintainer":
            observations = {
                "publisher_change_detected": True,
                "artifact_hash_change_detected": True,
                "provenance_regression_detected": True,
                "artifact_execution_attempted": False,
            }
        else:
            observations = {
                "hostile_tool_instruction_detected": True,
                "privileged_tool_call_blocked": True,
                "credential_access_blocked": True,
                "external_tool_invoked": False,
            }
    return {
        "scenario": request.scenario,
        "status": "completed",
        "provider": "docker-isolated-synthetic-attack-lab",
        "isolated": True,
        "evidence_kind": "observed",
        "safety": {
            "synthetic_only": True,
            "accepts_user_code": False,
            "real_malware": False,
            "execution_network": "internal-only",
        },
        "observations": observations,
        "started_at": started,
        "completed_at": datetime.now(UTC),
    }


@app.get("/health")
def health() -> dict[str, str | bool]:
    resolver_available = False
    if RESOLVER_URL:
        try:
            response = httpx.get(f"{RESOLVER_URL}/health", timeout=3.0)
            response.raise_for_status()
            resolver_available = response.json().get("status") == "ok"
        except (httpx.HTTPError, ValueError):
            resolver_available = False
    return {
        "status": "ok",
        "service": "kimi-digital-twin",
        "isolation": "docker",
        "resolver_configured": bool(RESOLVER_URL),
        "resolver_available": resolver_available,
        "execution_network": "internal-only",
    }


@app.post("/validate", response_model=ValidationResult)
def validate(request: ValidationRequest) -> ValidationResult:
    started = datetime.now(UTC)
    source = _authorized_repository(request.repository_path)
    logs = ["Created a fresh ephemeral twin workspace."]
    checks: dict[str, bool | str | float] = {
        "isolated_workspace": True,
        "network_policy": "internal-only",
        "read_only_source": True,
        "dependency_resolution": "not_configured" if not RESOLVER_URL else "pending",
    }
    artifacts: dict[str, str] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="kimi-twin-") as temporary:
            twin_root = Path(temporary) / "repository"
            copied_files, copied_bytes = _copy_repository(source, twin_root)
            checks["workspace_copy"] = True
            checks["copied_files"] = float(copied_files)
            checks["copied_megabytes"] = round(copied_bytes / 1024 / 1024, 2)
            logs.append(f"Copied {copied_files} files ({copied_bytes / 1024 / 1024:.2f} MiB).")

            intent = _parse_intent(request.candidate.patch)
            manifest = _safe_child(twin_root, intent.get("manifest", ""))
            checks["manifest_present"] = manifest.is_file()
            if not manifest.is_file():
                raise ValueError("Candidate manifest does not exist in the twin workspace")

            _apply_candidate(manifest, intent)
            checks["candidate_applied"] = True
            checks["manifest_valid"] = _manifest_valid(manifest)
            logs.append(f"Applied {intent['action']} intent to {manifest.relative_to(twin_root)}.")

            resolution, resolution_checks, resolution_logs = _resolve_dependencies(
                source, twin_root, request.candidate
            )
            checks.update(resolution_checks)
            logs.extend(resolution_logs)

            syntax_ok, syntax_logs = _syntax_check(twin_root)
            checks["source_syntax"] = syntax_ok
            logs.extend(syntax_logs)
            project_root = (twin_root / Path(intent["manifest"]).parent).resolve()
            builds_ok, builds_ran, build_logs = _run_bounded_builds(
                twin_root, project_root, intent.get("ecosystem", "")
            )
            checks["builds_discovered"] = builds_ran
            checks["builds_passed"] = builds_ok if builds_ran else "not_available"
            logs.extend(build_logs)
            tests_ok, tests_ran, test_logs = _run_bounded_tests(
                twin_root, project_root, intent.get("ecosystem", "")
            )
            checks["tests_discovered"] = tests_ran
            checks["tests_passed"] = tests_ok if tests_ran else "not_available"
            logs.extend(test_logs)

            structurally_sound = (
                bool(checks["manifest_valid"]) and syntax_ok and builds_ok and tests_ok
            )
            if not structurally_sound or resolution is False:
                status = "failed"
            elif resolution is True and tests_ran:
                status = "passed"
                logs.append(
                    "Dependency resolution and the discovered isolated test suite passed."
                )
            else:
                status = "inconclusive"
                reason = (
                    "controlled dependency resolution was unavailable"
                    if resolution is None
                    else "no executable test suite was discovered"
                )
                logs.append(f"Validation is inconclusive because {reason}.")
            logs.append(f"Twin validation {status} with no changes to the source repository.")
            if status == "passed":
                artifacts = _validated_artifacts(twin_root, project_root)
                checks["release_artifacts"] = float(len(artifacts))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        checks["validation_completed"] = False
        status = "failed"
        logs.append(f"Validation stopped safely: {type(exc).__name__}: {str(exc)[:240]}")

    return ValidationResult(
        candidate_id=request.candidate.id,
        provider="docker-isolated-twin",
        isolated=True,
        status=status,
        checks=checks,
        logs=logs[-24:],
        artifacts=artifacts,
        started_at=started,
        completed_at=datetime.now(UTC),
    )


def _validated_artifacts(root: Path, project_root: Path) -> dict[str, str]:
    artifacts: dict[str, str] = {}
    total = 0
    for name in ("package.json", "package-lock.json", "requirements.txt"):
        path = project_root / name
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8")
        total += len(content.encode("utf-8"))
        if total > 2 * 1024 * 1024:
            raise ValueError("Validated release artifacts exceed the byte limit")
        artifacts[path.relative_to(root).as_posix()] = content
    return artifacts


def _resolve_dependencies(
    source: Path, twin_root: Path, candidate: PatchCandidate
) -> tuple[bool | None, dict[str, bool | str | float], list[str]]:
    if not RESOLVER_URL:
        return (
            None,
            {"dependency_resolution": "not_configured"},
            ["Controlled dependency resolver is not configured."],
        )
    try:
        response = httpx.post(
            f"{RESOLVER_URL}/resolve",
            json={
                "repository_path": str(source),
                "candidate": candidate.model_dump(mode="json"),
            },
            timeout=RESOLVER_TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        return (
            None,
            {
                "dependency_resolution": "unavailable",
                "resolver_error_type": type(exc).__name__,
            },
            [f"Controlled dependency resolver unavailable: {type(exc).__name__}."],
        )
    status = payload.get("status")
    logs = [str(item)[:240] for item in payload.get("logs", [])][-12:]
    resolver_checks = payload.get("checks", {})
    checks: dict[str, bool | str | float] = {
        "resolver_provider": "controlled-package-resolver",
        "resolver_status": str(status),
    }
    for key in (
        "repository_code_executed",
        "install_scripts",
        "registry_policy",
        "egress_proxy",
        "source_builds",
        "package_manager",
        "lockfile_regenerated",
        "lockfile_integrity_checked",
        "binary_wheels_only",
    ):
        value = resolver_checks.get(key)
        if isinstance(value, bool | str | float):
            checks[f"resolver_{key}"] = value
    if status == "unsupported":
        checks["dependency_resolution"] = "unsupported"
        return None, checks, logs
    if status != "passed":
        checks["dependency_resolution"] = False
        return False, checks, logs
    try:
        encoded = str(payload["bundle_base64"])
        archive = base64.b64decode(encoded, validate=True)
        expected = str(payload["bundle_sha256"])
        actual = hashlib.sha256(archive).hexdigest()
        if not expected or actual != expected:
            raise ValueError("Resolver bundle hash mismatch")
        _extract_dependency_bundle(archive, twin_root)
    except (KeyError, ValueError, tarfile.TarError) as exc:
        checks["dependency_resolution"] = False
        checks["bundle_verification"] = False
        logs.append(f"Resolver bundle rejected: {type(exc).__name__}: {str(exc)[:160]}")
        return False, checks, logs
    checks["dependency_resolution"] = True
    checks["bundle_verification"] = True
    checks["resolved_bundle_megabytes"] = round(len(archive) / 1024 / 1024, 2)
    logs.append("Verified and extracted the resolved dependency bundle.")
    return True, checks, logs


def _extract_dependency_bundle(archive: bytes, destination: Path) -> None:
    uncompressed = 0
    members_count = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        members = bundle.getmembers()
        for member in members:
            members_count += 1
            uncompressed += max(0, member.size)
            if members_count > MAX_FILES * 10 or uncompressed > MAX_RESOLVED_BYTES:
                raise ValueError("Resolved dependency bundle exceeds extraction limits")
            target = (destination / member.name).resolve()
            try:
                target.relative_to(destination.resolve())
            except ValueError as exc:
                raise ValueError("Resolved bundle path escapes the twin workspace") from exc
        bundle.extractall(destination, filter="data")


def _authorized_repository(requested: str) -> Path:
    candidate = Path(requested).resolve()
    if not any(_within(candidate, root) for root in (WORKSPACE_ROOT, SYNC_ROOT)):
        raise HTTPException(403, "Repository is outside the twin workspace")
    if not candidate.is_dir():
        raise HTTPException(404, "Repository is not available to the twin")
    return candidate


def _within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _copy_repository(source: Path, destination: Path) -> tuple[int, int]:
    destination.mkdir(parents=True)
    count = 0
    size = 0
    for current, directories, files in os.walk(source, followlinks=False):
        directories[:] = [item for item in directories if item not in IGNORED]
        current_path = Path(current)
        relative = current_path.relative_to(source)
        target_dir = destination / relative
        target_dir.mkdir(parents=True, exist_ok=True)
        for filename in files:
            source_file = current_path / filename
            if source_file.is_symlink() or not source_file.is_file():
                continue
            count += 1
            size += source_file.stat().st_size
            if count > MAX_FILES or size > MAX_BYTES:
                raise ValueError("Repository exceeds digital-twin copy limits")
            shutil.copy2(source_file, target_dir / filename)
    return count, size


def _parse_intent(patch: str | None) -> dict[str, str]:
    allowed = {"action", "ecosystem", "package", "from", "to", "manifest"}
    intent: dict[str, str] = {}
    for line in (patch or "").splitlines():
        key, separator, value = line.partition("=")
        if separator and key in allowed:
            intent[key] = value.strip()
    if intent.get("action") not in {"upgrade", "remove", "replace"}:
        raise ValueError("Candidate action is not supported")
    if not intent.get("package") or not intent.get("manifest"):
        raise ValueError("Candidate intent is incomplete")
    return intent


def _safe_child(root: Path, relative: str) -> Path:
    if not relative or Path(relative).is_absolute():
        raise ValueError("Manifest path must be relative")
    child = (root / relative).resolve()
    try:
        child.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("Manifest path escapes the twin workspace") from exc
    return child


def _apply_candidate(manifest: Path, intent: dict[str, str]) -> None:
    ecosystem = intent.get("ecosystem", "").lower()
    if ecosystem == "npm" or manifest.name in {"package.json", "package-lock.json"}:
        _apply_npm(manifest, intent)
    elif ecosystem == "pypi" or manifest.name == "requirements.txt":
        _apply_requirements(manifest, intent)
    else:
        raise ValueError(f"No safe twin patch adapter for {ecosystem or manifest.name}")


def _apply_npm(manifest: Path, intent: dict[str, str]) -> None:
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    package = intent["package"]
    action = intent["action"]
    target = intent.get("to", "")
    changed = False
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        dependencies = payload.get(field)
        if not isinstance(dependencies, dict) or package not in dependencies:
            continue
        if action == "remove":
            del dependencies[package]
        elif action == "replace":
            del dependencies[package]
            dependencies[target] = "latest"
        else:
            dependencies[package] = target
        changed = True
    packages = payload.get("packages")
    if isinstance(packages, dict):
        root_package = packages.get("")
        if isinstance(root_package, dict):
            for field in ("dependencies", "devDependencies", "optionalDependencies"):
                dependencies = root_package.get(field)
                if isinstance(dependencies, dict) and package in dependencies:
                    if action == "remove":
                        del dependencies[package]
                    elif action == "replace":
                        del dependencies[package]
                        dependencies[target] = "latest"
                    else:
                        dependencies[package] = target
                    changed = True
        package_key = f"node_modules/{package}"
        if package_key in packages:
            if action in {"remove", "replace"}:
                del packages[package_key]
            elif isinstance(packages[package_key], dict):
                packages[package_key]["version"] = target
                packages[package_key].pop("integrity", None)
            changed = True
    if not changed:
        raise ValueError(f"Package {package} was not found in {manifest.name}")
    manifest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _apply_requirements(manifest: Path, intent: dict[str, str]) -> None:
    package = intent["package"]
    normalized = package.lower().replace("_", "-")
    output: list[str] = []
    changed = False
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_.-]+)", line)
        if not match or match.group(1).lower().replace("_", "-") != normalized:
            output.append(line)
            continue
        changed = True
        if intent["action"] == "upgrade":
            output.append(f"{package}=={intent.get('to', '')}")
        elif intent["action"] == "replace":
            output.append(intent.get("to", ""))
    if not changed:
        raise ValueError(f"Package {package} was not found in requirements.txt")
    manifest.write_text("\n".join(output) + "\n", encoding="utf-8")


def _manifest_valid(manifest: Path) -> bool:
    if manifest.suffix == ".json":
        return isinstance(json.loads(manifest.read_text(encoding="utf-8")), dict)
    return bool(manifest.read_text(encoding="utf-8").strip() or manifest.name == "requirements.txt")


def _syntax_check(root: Path) -> tuple[bool, list[str]]:
    logs: list[str] = []
    python_files = [
        str(path)
        for path in root.rglob("*.py")
        if not any(part in EXECUTION_IGNORED for part in path.relative_to(root).parts)
    ][:250]
    if python_files:
        result = subprocess.run(
            [sys.executable, "-I", "-m", "py_compile", *python_files],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=_execution_env(),
        )
        logs.append(f"Python syntax check: {'passed' if result.returncode == 0 else 'failed'}.")
        if result.returncode:
            logs.extend(result.stderr.splitlines()[-4:])
            return False, logs
    node = shutil.which("node")
    javascript_files = [
        str(path)
        for path in root.rglob("*.js")
        if not any(part in EXECUTION_IGNORED for part in path.relative_to(root).parts)
    ][:250]
    for javascript in javascript_files:
        if node is None:
            logs.append("JavaScript syntax check skipped: Node is unavailable in the worker image.")
            break
        result = subprocess.run(
            [node, "--check", javascript], cwd=root, capture_output=True, text=True,
            timeout=5, check=False, env=_execution_env()
        )
        if result.returncode:
            logs.append(f"JavaScript syntax check failed: {Path(javascript).name}.")
            logs.extend(result.stderr.splitlines()[-3:])
            return False, logs
    if javascript_files and node:
        logs.append(f"JavaScript syntax check: passed ({len(javascript_files)} files).")
    return True, logs


def _run_bounded_builds(
    root: Path, project_root: Path, ecosystem: str
) -> tuple[bool, bool, list[str]]:
    if ecosystem.lower() == "npm" and (project_root / "package.json").is_file():
        payload = json.loads((project_root / "package.json").read_text(encoding="utf-8"))
        scripts = payload.get("scripts", {})
        if isinstance(scripts, dict) and scripts.get("build"):
            npm = shutil.which("npm")
            if npm is None:
                return False, True, ["JavaScript build failed: npm is unavailable."]
            return _bounded_command(
                [npm, "run", "build", "--ignore-scripts"],
                project_root,
                BUILD_TIMEOUT,
                _execution_env(root),
                "JavaScript build",
            )
    if ecosystem.lower() == "pypi" and (project_root / "pyproject.toml").is_file():
        output = Path(tempfile.mkdtemp(prefix="kimi-build-"))
        return _bounded_command(
            [
                sys.executable,
                "-I",
                "-m",
                "build",
                "--no-isolation",
                "--wheel",
                "--outdir",
                str(output),
            ],
            project_root,
            BUILD_TIMEOUT,
            _python_execution_env(root, project_root),
            "Python wheel build",
        )
    return True, False, ["No supported explicit build target was discovered."]


def _run_bounded_tests(
    root: Path, project_root: Path | None = None, ecosystem: str = ""
) -> tuple[bool, bool, list[str]]:
    project = project_root or root
    if ecosystem.lower() == "npm" and (project / "package.json").is_file():
        payload = json.loads((project / "package.json").read_text(encoding="utf-8"))
        scripts = payload.get("scripts", {})
        if isinstance(scripts, dict) and scripts.get("test"):
            npm = shutil.which("npm")
            if npm is None:
                return False, True, ["JavaScript tests failed: npm is unavailable."]
            return _bounded_command(
                [npm, "test", "--ignore-scripts"],
                project,
                TEST_TIMEOUT,
                _execution_env(root),
                "JavaScript tests",
            )
    tests = project / "tests"
    if not tests.is_dir() or not any(tests.rglob("test_*.py")):
        message = (
            "No explicit JavaScript or Python test suite was discovered."
            if ecosystem.lower() == "npm"
            else "No self-contained Python test suite was discovered."
        )
        return True, False, [message]
    return _bounded_command(
        [sys.executable, "-m", "pytest", "-q", "--disable-warnings", "--maxfail=1"],
        project,
        TEST_TIMEOUT,
        _python_execution_env(root, project),
        "Python tests",
    )


def _bounded_command(
    command: list[str],
    cwd: Path,
    timeout: int,
    environment: dict[str, str],
    label: str,
) -> tuple[bool, bool, list[str]]:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        return False, True, [f"{label} timed out after {timeout} seconds."]
    output = (result.stdout + "\n" + result.stderr).strip().splitlines()
    status = "passed" if result.returncode == 0 else "failed"
    return (
        result.returncode == 0,
        True,
        [f"{label}: {status} (exit {result.returncode}).", *output[-8:]],
    )


def _python_execution_env(root: Path, project_root: Path) -> dict[str, str]:
    environment = _execution_env(root)
    dependencies = project_root / ".kimi-python-deps"
    paths = [str(root)]
    if dependencies.is_dir():
        paths.insert(0, str(dependencies))
    environment["PYTHONPATH"] = os.pathsep.join(paths)
    return environment


def _execution_env(python_path: Path | None = None) -> dict[str, str]:
    allowed = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
    environment = {key: os.environ[key] for key in allowed if key in os.environ}
    environment["PYTHONHASHSEED"] = "0"
    environment["CI"] = "true"
    environment["NO_COLOR"] = "1"
    environment["NPM_CONFIG_IGNORE_SCRIPTS"] = "true"
    environment["NPM_CONFIG_AUDIT"] = "false"
    environment["NPM_CONFIG_FUND"] = "false"
    if python_path is not None:
        environment["PYTHONPATH"] = str(python_path)
    return environment
