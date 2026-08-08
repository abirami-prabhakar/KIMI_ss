import base64
import hashlib
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from kimi import resolver_worker
from kimi.domain import PatchCandidate
from kimi.resolver_worker import ResolutionRejected, ResolutionRequest


def candidate() -> PatchCandidate:
    return PatchCandidate(
        finding_id="finding-test",
        strategy="minimum_safe_upgrade",
        title="Upgrade demo",
        description="Validate the safe version in isolation",
        changed_files=["package.json"],
        patch=(
            "action=upgrade\necosystem=npm\npackage=demo\n"
            "from=1.0.0\nto=1.1.0\nmanifest=package.json\n"
        ),
    )


def test_resolver_rejects_non_registry_dependency_sources(tmp_path: Path) -> None:
    npm_manifest = tmp_path / "package.json"
    npm_manifest.write_text(
        json.dumps({"dependencies": {"unsafe": "https://attacker.invalid/pkg.tgz"}}),
        encoding="utf-8",
    )
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "safe==1.0.0\nunsafe @ https://attacker.invalid/pkg.whl\n",
        encoding="utf-8",
    )

    with pytest.raises(ResolutionRejected):
        resolver_worker._validate_npm_manifest(npm_manifest)
    with pytest.raises(ResolutionRejected):
        resolver_worker._validate_requirements(requirements)


def test_resolver_returns_hash_verified_bundle_without_running_repository_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "package.json").write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )

    def fake_resolve(source, bundle_root, intent, checks, logs, temporary_root):
        project = bundle_root
        project.mkdir(parents=True)
        (project / "resolved.txt").write_text("resolved", encoding="utf-8")
        checks["package_manager"] = "npm"

    monkeypatch.setattr(resolver_worker, "WORKSPACE_ROOT", tmp_path.resolve())
    monkeypatch.setattr(resolver_worker, "_resolve_npm", fake_resolve)

    response = resolver_worker.resolve(
        ResolutionRequest(repository_path=str(repository), candidate=candidate())
    )

    archive = base64.b64decode(response.bundle_base64)
    assert response.status == "passed"
    assert response.checks["repository_code_executed"] is False
    assert hashlib.sha256(archive).hexdigest() == response.bundle_sha256
    archive_path = tmp_path / "bundle.tar.gz"
    archive_path.write_bytes(archive)
    with tarfile.open(archive_path, "r:gz") as bundle:
        assert bundle.getnames() == ["resolved.txt"]


def test_resolver_package_manager_timeout_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(["npm"], timeout=1)

    monkeypatch.setattr(resolver_worker.subprocess, "run", timeout)

    with pytest.raises(ResolutionRejected, match="exceeded"):
        resolver_worker._run(["npm"], tmp_path, {}, [])


def test_npm_resolver_regenerates_and_checks_lock_without_scripts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "package.json").write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )
    lock = {
        "name": "fixture",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"demo": "1.0.0"}},
            "node_modules/demo": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
                "integrity": "sha512-test",
            },
        },
    }
    (source / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command, cwd, environment, logs):
        commands.append(command)
        if "--package-lock-only" in command:
            updated = dict(lock)
            updated["packages"] = dict(lock["packages"])
            updated["packages"]["node_modules/demo"] = {
                "version": "1.1.0",
                "resolved": "https://registry.npmjs.org/demo/-/demo-1.1.0.tgz",
                "integrity": "sha512-updated",
            }
            (cwd / "package-lock.json").write_text(
                json.dumps(updated), encoding="utf-8"
            )
        else:
            (cwd / "node_modules" / "demo").mkdir(parents=True)

    monkeypatch.setattr(resolver_worker.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(resolver_worker, "_run", fake_run)
    bundle = tmp_path / "bundle"
    checks: dict[str, bool | str | float] = {}
    logs: list[str] = []

    resolver_worker._resolve_npm(
        source,
        bundle,
        resolver_worker._parse_intent(candidate().patch),
        checks,
        logs,
        tmp_path,
    )

    assert checks["lockfile_regenerated"] is True
    assert checks["lockfile_integrity_checked"] is True
    assert len(commands) == 2
    assert all("--ignore-scripts" in command for command in commands)
    assert json.loads((bundle / "package.json").read_text())["dependencies"]["demo"] == "1.1.0"


def test_python_resolver_accepts_only_exact_binary_wheel_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "requirements.txt").write_text("demo==1.0.0\n", encoding="utf-8")
    captured: list[str] = []

    def fake_run(command, cwd, environment, logs):
        captured.extend(command)
        target = Path(command[command.index("--target") + 1])
        target.mkdir(parents=True)

    python_candidate = candidate()
    python_candidate.patch = (
        "action=upgrade\necosystem=PyPI\npackage=demo\n"
        "from=1.0.0\nto=1.1.0\nmanifest=requirements.txt\n"
    )
    monkeypatch.setattr(resolver_worker, "_run", fake_run)
    checks: dict[str, bool | str | float] = {}

    resolver_worker._resolve_python(
        source,
        tmp_path / "bundle",
        resolver_worker._parse_intent(python_candidate.patch),
        checks,
        [],
        tmp_path,
    )

    assert "--only-binary=:all:" in captured
    assert checks["binary_wheels_only"] is True
    assert (tmp_path / "bundle" / "requirements.txt").read_text() == "demo==1.1.0\n"


def test_resolver_reports_unsupported_ecosystem_and_safe_resolution_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "Cargo.lock").write_text("lock", encoding="utf-8")
    unsupported_candidate = candidate()
    unsupported_candidate.patch = (
        "action=upgrade\necosystem=crates.io\npackage=demo\n"
        "from=1.0.0\nto=1.1.0\nmanifest=Cargo.lock\n"
    )
    monkeypatch.setattr(resolver_worker, "WORKSPACE_ROOT", tmp_path.resolve())

    unsupported = resolver_worker.resolve(
        ResolutionRequest(
            repository_path=str(repository), candidate=unsupported_candidate
        )
    )
    assert unsupported.status == "unsupported"

    (repository / "package.json").write_text(
        json.dumps({"dependencies": {"demo": "1.0.0"}}), encoding="utf-8"
    )

    def reject(*args, **kwargs):
        raise ResolutionRejected("controlled failure")

    monkeypatch.setattr(resolver_worker, "_resolve_npm", reject)
    failed = resolver_worker.resolve(
        ResolutionRequest(repository_path=str(repository), candidate=candidate())
    )
    assert failed.status == "failed"
    assert failed.checks["dependency_resolution"] is False


def test_resolver_environment_preserves_only_configured_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:3128")
    monkeypatch.setenv("UNRELATED_SECRET", "must-not-pass")

    environment = resolver_worker._resolver_env(tmp_path)

    assert environment["HTTPS_PROXY"] == "http://proxy.test:3128"
    assert environment["NPM_CONFIG_HTTPS_PROXY"] == "http://proxy.test:3128"
    assert "UNRELATED_SECRET" not in environment
