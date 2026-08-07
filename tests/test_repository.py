from pathlib import Path

import pytest

from kimi.services.repository import (
    DependencyAnalyzer,
    RepositoryAccessError,
    RepositoryScanner,
)

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


def test_inventory_and_dependencies() -> None:
    scanner = RepositoryScanner(FIXTURE.parent)
    root = scanner.resolve("vulnerable_app")
    languages, manifests = scanner.inventory(root)
    components = DependencyAnalyzer().analyze(root, manifests)

    assert languages == ["JavaScript", "Python"]
    assert "package.json" in manifests
    assert "requirements.txt" in manifests
    assert {(item.ecosystem, item.name, item.version) for item in components} >= {
        ("npm", "lodash", "4.17.20"),
        ("PyPI", "requests", "2.31.0"),
    }


def test_repository_cannot_escape_workspace(tmp_path: Path) -> None:
    scanner = RepositoryScanner(tmp_path)
    with pytest.raises(RepositoryAccessError):
        scanner.resolve(str(FIXTURE))


def test_unrelated_lockfile_does_not_hide_package_manifest(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "package.json").write_text('{"dependencies":{"alpha":"1.0.0"}}', encoding="utf-8")
    (first / "package-lock.json").write_text(
        '{"packages":{"":{"dependencies":{"alpha":"1.0.0"}},'
        '"node_modules/alpha":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    (second / "package.json").write_text('{"dependencies":{"beta":"2.0.0"}}', encoding="utf-8")
    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    assert {item.name for item in components} == {"alpha", "beta"}
