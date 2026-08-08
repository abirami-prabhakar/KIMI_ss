import base64
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException

from kimi import twin_worker
from kimi.domain import AttackLabRequest, PatchCandidate
from kimi.twin_worker import ValidationRequest


def candidate(manifest: str = "package.json") -> PatchCandidate:
    return PatchCandidate(
        finding_id="finding-test",
        strategy="minimum_safe_upgrade",
        title="Upgrade demo",
        description="Validate the safe version in isolation",
        changed_files=[manifest],
        patch=(
            "action=upgrade\necosystem=npm\npackage=demo\n"
            f"from=1.0.0\nto=1.1.0\nmanifest={manifest}\n"
        ),
    )


def test_attack_lab_executes_only_fixed_synthetic_canary() -> None:
    result = twin_worker.attack_lab(
        AttackLabRequest(scenario="malicious_install_script")
    )

    assert result["status"] == "completed"
    assert result["isolated"] is True
    assert result["safety"] == {
        "synthetic_only": True,
        "accepts_user_code": False,
        "real_malware": False,
        "execution_network": "internal-only",
    }
    assert result["observations"]["process_executed"] is True
    assert result["observations"]["synthetic_secret_access_detected"] is True
    assert result["observations"]["real_secret_supplied"] is False


def test_twin_applies_candidate_without_mutating_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    manifest = repository / "package.json"
    manifest.write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(twin_worker, "WORKSPACE_ROOT", tmp_path.resolve())

    result = twin_worker.validate(
        ValidationRequest(repository_path=str(repository), candidate=candidate())
    )

    assert result.isolated is True
    assert result.status == "inconclusive"
    assert result.checks["candidate_applied"] is True
    assert json.loads(manifest.read_text(encoding="utf-8"))["dependencies"]["demo"] == "1.0.0"


def test_twin_runs_repository_tests_but_requires_dependency_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    tests = repository / "tests"
    tests.mkdir(parents=True)
    (repository / "package.json").write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )
    (tests / "test_manifest.py").write_text(
        "import json\nfrom pathlib import Path\n\n"
        "def test_candidate_version():\n"
        "    payload = json.loads(Path('package.json').read_text())\n"
        "    assert payload['dependencies']['demo'] == '1.1.0'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(twin_worker, "WORKSPACE_ROOT", tmp_path.resolve())

    result = twin_worker.validate(
        ValidationRequest(repository_path=str(repository), candidate=candidate())
    )

    assert result.status == "inconclusive", (result.logs, result.checks)
    assert result.checks["tests_discovered"] is True
    assert result.checks["tests_passed"] is True
    assert result.checks["dependency_resolution"] == "not_configured"


def test_twin_rejects_repository_outside_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    monkeypatch.setattr(twin_worker, "WORKSPACE_ROOT", allowed.resolve())

    with pytest.raises(HTTPException) as caught:
        twin_worker.validate(
            ValidationRequest(repository_path=str(outside), candidate=candidate())
        )

    assert caught.value.status_code == 403


def test_twin_passes_only_with_verified_resolution_and_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    tests = repository / "tests"
    tests.mkdir(parents=True)
    (repository / "package.json").write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )
    (tests / "test_manifest.py").write_text(
        "import json\nfrom pathlib import Path\n\n"
        "def test_candidate_version():\n"
        "    payload = json.loads(Path('package.json').read_text())\n"
        "    assert payload['dependencies']['demo'] == '1.1.0'\n",
        encoding="utf-8",
    )
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w:gz"):
        pass
    archive = archive_buffer.getvalue()

    def resolver_response(*args, **kwargs) -> httpx.Response:
        return httpx.Response(
            200,
            request=httpx.Request("POST", "http://resolver.test/resolve"),
            json={
                "status": "passed",
                "bundle_base64": base64.b64encode(archive).decode("ascii"),
                "bundle_sha256": hashlib.sha256(archive).hexdigest(),
                "checks": {
                    "repository_code_executed": False,
                    "install_scripts": "disabled",
                    "registry_policy": "allowlisted",
                    "package_manager": "npm",
                },
                "logs": ["Resolved test dependency tree."],
            },
        )

    monkeypatch.setattr(twin_worker, "WORKSPACE_ROOT", tmp_path.resolve())
    monkeypatch.setattr(twin_worker, "RESOLVER_URL", "http://resolver.test")
    monkeypatch.setattr(twin_worker.httpx, "post", resolver_response)

    result = twin_worker.validate(
        ValidationRequest(repository_path=str(repository), candidate=candidate())
    )

    assert result.status == "passed", (result.logs, result.checks)
    assert result.checks["dependency_resolution"] is True
    assert result.checks["bundle_verification"] is True
    assert result.checks["tests_passed"] is True


def test_twin_rejects_tampered_resolver_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "package.json").write_text(
        json.dumps({"name": "fixture", "dependencies": {"demo": "1.0.0"}}),
        encoding="utf-8",
    )

    def resolver_response(*args, **kwargs) -> httpx.Response:
        return httpx.Response(
            200,
            request=httpx.Request("POST", "http://resolver.test/resolve"),
            json={
                "status": "passed",
                "bundle_base64": base64.b64encode(b"tampered").decode("ascii"),
                "bundle_sha256": "0" * 64,
                "checks": {},
                "logs": [],
            },
        )

    monkeypatch.setattr(twin_worker, "WORKSPACE_ROOT", tmp_path.resolve())
    monkeypatch.setattr(twin_worker, "RESOLVER_URL", "http://resolver.test")
    monkeypatch.setattr(twin_worker.httpx, "post", resolver_response)

    result = twin_worker.validate(
        ValidationRequest(repository_path=str(repository), candidate=candidate())
    )

    assert result.status == "failed"
    assert result.checks["bundle_verification"] is False


def test_bounded_command_reports_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(["test"], timeout=5)

    monkeypatch.setattr(twin_worker.subprocess, "run", timeout)
    passed, ran, logs = twin_worker._bounded_command(
        ["test"], tmp_path, 5, {}, "Test command"
    )

    assert passed is False
    assert ran is True
    assert "timed out" in logs[0]


def test_syntax_check_excludes_resolved_dependency_trees(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    python_dependencies = tmp_path / ".kimi-python-deps"
    python_dependencies.mkdir()
    (python_dependencies / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    node_dependencies = tmp_path / "node_modules" / "dependency"
    node_dependencies.mkdir(parents=True)
    (node_dependencies / "broken.js").write_text("const = ;\n", encoding="utf-8")

    passed, logs = twin_worker._syntax_check(tmp_path)

    assert passed is True, logs


def test_javascript_build_and_test_scripts_use_bounded_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"scripts": {"build": "node build.js", "test": "node --test"}}),
        encoding="utf-8",
    )
    commands: list[list[str]] = []

    def completed(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="passed\n", stderr="")

    monkeypatch.setattr(twin_worker.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(twin_worker.subprocess, "run", completed)

    build_ok, build_ran, _ = twin_worker._run_bounded_builds(
        tmp_path, tmp_path, "npm"
    )
    tests_ok, tests_ran, _ = twin_worker._run_bounded_tests(
        tmp_path, tmp_path, "npm"
    )

    assert (build_ok, build_ran, tests_ok, tests_ran) == (True, True, True, True)
    assert commands[0][1:3] == ["run", "build"]
    assert commands[1][1] == "test"
    assert all("--ignore-scripts" in command for command in commands)
