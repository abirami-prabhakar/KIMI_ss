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


def test_repository_accepts_explicit_synchronization_root(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    synchronized = tmp_path / "synchronized"
    repository = synchronized / "acme" / "demo"
    workspace.mkdir()
    repository.mkdir(parents=True)

    scanner = RepositoryScanner(workspace, [synchronized])

    assert scanner.resolve(str(repository)) == repository.resolve()


def test_malformed_json_manifest_shapes_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('"not-an-object"', encoding="utf-8")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "package.json").write_text(
        '{"dependencies":"not-an-object","devDependencies":[]}', encoding="utf-8"
    )
    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)

    assert DependencyAnalyzer().analyze(tmp_path, manifests) == []


def test_commit_sha_reads_loose_git_ref_without_git_executable(tmp_path: Path) -> None:
    expected = "0123456789abcdef0123456789abcdef01234567"
    (tmp_path / ".git" / "refs" / "heads").mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text(
        "ref: refs/heads/main\n", encoding="utf-8"
    )
    (tmp_path / ".git" / "refs" / "heads" / "main").write_text(
        f"{expected}\n", encoding="utf-8"
    )

    assert RepositoryScanner.commit_sha(tmp_path) == expected


def test_commit_sha_reads_packed_ref_and_rejects_invalid_values(tmp_path: Path) -> None:
    expected = "abcdef0123456789abcdef0123456789abcdef01"
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text(
        "ref: refs/heads/release\n", encoding="utf-8"
    )
    (tmp_path / ".git" / "packed-refs").write_text(
        f"# pack-refs\n{expected} refs/heads/release\n", encoding="utf-8"
    )

    assert RepositoryScanner.commit_sha(tmp_path) == expected
    (tmp_path / ".git" / "HEAD").write_text("not-a-sha\n", encoding="utf-8")
    assert RepositoryScanner._git_metadata_sha(tmp_path) is None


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


def test_additional_ecosystem_lockfiles_are_parsed(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests==2.32.0", "rich>=13"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname="demo"\nversion="0.1.0"\n[dependencies]\nserde="1"\n',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n[[package]]\nname="serde"\nversion="1.0.210"\n'
        'checksum="abc"\ndependencies=["syn 2.0.1"]\n'
        '[[package]]\nname="syn"\nversion="2.0.1"\n',
        encoding="utf-8",
    )
    (tmp_path / "Gemfile").write_text("gem 'rack'\n", encoding="utf-8")
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  specs:\n    rack (3.1.0)\n      rackup (>= 1.0)\n"
        "    rackup (2.1.0)\n\nPLATFORMS\n  ruby\n\n"
        "DEPENDENCIES\n  rack\n",
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<properties><junit.version>5.11.0</junit.version></properties>"
        "<dependencies><dependency><groupId>org.junit.jupiter</groupId>"
        "<artifactId>junit-jupiter</artifactId><version>${junit.version}</version>"
        "<scope>test</scope></dependency></dependencies></project>",
        encoding="utf-8",
    )
    web = tmp_path / "web"
    web.mkdir()
    (web / "package.json").write_text(
        '{"dependencies":{"left-pad":"^1.3.0"}}', encoding="utf-8"
    )
    (web / "yarn.lock").write_text(
        'left-pad@^1.3.0:\n  version "1.3.0"\n  resolved "https://example.invalid"\n'
        "  dependencies:\n    repeat-string \"^1.6.1\"\n\n"
        'repeat-string@^1.6.1:\n  version "1.6.1"\n',
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_key = {(item.ecosystem, item.name): item for item in components}

    assert by_key[("PyPI", "requests")].version == "2.32.0"
    assert by_key[("PyPI", "rich")].version == "unresolved"
    assert by_key[("crates.io", "serde")].version == "1.0.210"
    assert by_key[("crates.io", "serde")].direct is True
    assert by_key[("crates.io", "serde")].dependencies == [
        "pkg:cargo/syn@2.0.1"
    ]
    assert by_key[("crates.io", "serde")].dependency_graph_complete is True
    assert by_key[("crates.io", "syn")].direct is False
    assert by_key[("RubyGems", "rack")].version == "3.1.0"
    assert by_key[("RubyGems", "rack")].dependencies == [
        "pkg:gem/rackup@2.1.0"
    ]
    assert by_key[("Maven", "org.junit.jupiter:junit-jupiter")].version == "5.11.0"
    assert by_key[("npm", "left-pad")].version == "1.3.0"
    assert by_key[("npm", "left-pad")].dependencies == [
        "pkg:npm/repeat-string@1.6.1"
    ]


def test_pnpm_pipfile_and_gradle_are_parsed(tmp_path: Path) -> None:
    node = tmp_path / "node"
    node.mkdir()
    (node / "package.json").write_text(
        '{"dependencies":{"chalk":"5.3.0"}}', encoding="utf-8"
    )
    (node / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n"
        "  chalk@5.3.0:\n    resolution: {integrity: sha512-chalk}\n"
        "  ansi-styles@6.2.1:\n    resolution: {integrity: sha512-ansi}\n"
        "snapshots:\n  chalk@5.3.0:\n    dependencies:\n"
        "      ansi-styles: 6.2.1\n  ansi-styles@6.2.1: {}\n",
        encoding="utf-8",
    )
    (tmp_path / "Pipfile.lock").write_text(
        '{"default":{"flask":{"version":"==3.0.3","hashes":["sha256:abc"]}},'
        '"develop":{"pytest":{"version":"==8.3.3"}}}',
        encoding="utf-8",
    )
    (tmp_path / "build.gradle.kts").write_text(
        'dependencies {\n implementation("com.squareup.okhttp3:okhttp:4.12.0")\n'
        ' testImplementation("org.junit.jupiter:junit-jupiter:5.11.0")\n}\n',
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_key = {(item.ecosystem, item.name): item for item in components}

    assert by_key[("npm", "chalk")].version == "5.3.0"
    assert by_key[("npm", "chalk")].direct is True
    assert by_key[("npm", "chalk")].dependencies == [
        "pkg:npm/ansi-styles@6.2.1"
    ]
    assert by_key[("npm", "chalk")].dependency_graph_complete is True
    assert by_key[("PyPI", "flask")].version == "3.0.3"
    assert by_key[("PyPI", "pytest")].development is True
    assert by_key[("Maven", "com.squareup.okhttp3:okhttp")].version == "4.12.0"
    assert by_key[("Maven", "org.junit.jupiter:junit-jupiter")].development is True


def test_go_sum_gives_accurate_resolved_versions_without_edges(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire (\n"
        "\tgithub.com/direct/pkg v1.2.3\n"
        "\tgithub.com/indirect/pkg v0.9.0 // indirect\n)\n",
        encoding="utf-8",
    )
    (tmp_path / "go.sum").write_text(
        "github.com/direct/pkg v1.2.3 h1:abc=\n"
        "github.com/direct/pkg v1.2.3/go.mod h1:abcmod=\n"
        "github.com/indirect/pkg v0.9.0 h1:def=\n"
        "github.com/indirect/pkg v0.9.0/go.mod h1:defmod=\n",
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_key = {(item.ecosystem, item.name): item for item in components}

    assert by_key[("Go", "github.com/direct/pkg")].version == "v1.2.3"
    assert by_key[("Go", "github.com/direct/pkg")].direct is True
    assert by_key[("Go", "github.com/direct/pkg")].dependency_graph_source == "go.sum"
    assert by_key[("Go", "github.com/indirect/pkg")].direct is False
    # go.sum never records which module required which; only the resolved set.
    assert by_key[("Go", "github.com/indirect/pkg")].dependencies == []
    assert by_key[("Go", "github.com/indirect/pkg")].dependency_graph_complete is False
    # go.sum wins over go.mod for the same directory: it reflects the resolved set,
    # not just declared requirements, so go.mod's own component list is not also added.
    assert sum(1 for item in components if item.ecosystem == "Go") == 2


def test_gradle_lockfile_gives_resolved_versions_per_configuration(tmp_path: Path) -> None:
    (tmp_path / "gradle.lockfile").write_text(
        "# This is a Gradle generated file for dependency locking.\n"
        "com.squareup.okhttp3:okhttp:4.12.0=compileClasspath,runtimeClasspath\n"
        "org.junit.jupiter:junit-jupiter:5.11.0=testCompileClasspath,testRuntimeClasspath\n"
        "empty=\n",
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_key = {(item.ecosystem, item.name): item for item in components}

    assert by_key[("Maven", "com.squareup.okhttp3:okhttp")].version == "4.12.0"
    assert by_key[("Maven", "com.squareup.okhttp3:okhttp")].development is False
    assert by_key[("Maven", "org.junit.jupiter:junit-jupiter")].development is True
    assert (
        by_key[("Maven", "org.junit.jupiter:junit-jupiter")].dependency_graph_source
        == "gradle.lockfile"
    )


def test_package_lock_v1_retains_observed_transitive_edges(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"parent":"1.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":1,"dependencies":{'
        '"parent":{"version":"1.0.0","requires":{"child":"^2.0.0"}},'
        '"child":{"version":"2.1.0"}}}',
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_name = {item.name: item for item in components}

    assert by_name["parent"].direct is True
    assert by_name["parent"].dependencies == ["pkg:npm/child@2.1.0"]
    assert by_name["parent"].dependency_graph_complete is True
    assert by_name["child"].dependency_graph_complete is True


def test_poetry_lock_retains_dependency_edges_and_direct_scope(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry.dependencies]\npython="^3.12"\nrequests="^2.32"\n',
        encoding="utf-8",
    )
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname="requests"\nversion="2.32.3"\n'
        'category="main"\n[package.dependencies]\nurllib3=">=1.21.1"\n\n'
        '[[package]]\nname="urllib3"\nversion="2.2.3"\ncategory="main"\n',
        encoding="utf-8",
    )

    scanner = RepositoryScanner(tmp_path)
    _, manifests = scanner.inventory(tmp_path)
    components = DependencyAnalyzer().analyze(tmp_path, manifests)
    by_name = {item.name: item for item in components}

    assert by_name["requests"].direct is True
    assert by_name["requests"].dependencies == ["pkg:pypi/urllib3@2.2.3"]
    assert by_name["requests"].dependency_graph_complete is True
    assert by_name["urllib3"].direct is False
