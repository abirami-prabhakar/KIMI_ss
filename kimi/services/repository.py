from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

from kimi.domain import Component

LANGUAGE_MARKERS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".cs": "C#",
}

MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "Pipfile.lock",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "Gemfile",
    "Gemfile.lock",
    "gradle.lockfile",
}

IGNORED_PARTS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}


def iter_repository_files(root: Path):
    """Yield files while pruning generated, vendored, and VCS directories."""
    for directory, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_PARTS]
        base = Path(directory)
        for filename in filenames:
            yield base / filename


class RepositoryAccessError(ValueError):
    pass


class RepositoryScanner:
    def __init__(
        self, allowed_root: Path, additional_allowed_roots: list[Path] | None = None
    ) -> None:
        self.allowed_root = allowed_root.resolve()
        self.allowed_roots = [self.allowed_root]
        for root in additional_allowed_roots or []:
            resolved = root.resolve()
            if resolved not in self.allowed_roots:
                self.allowed_roots.append(resolved)

    def resolve(self, requested_path: str) -> Path:
        candidate = Path(requested_path)
        if not candidate.is_absolute():
            candidate = self.allowed_root / candidate
        candidate = candidate.resolve()
        if not any(_is_relative_to(candidate, root) for root in self.allowed_roots):
            raise RepositoryAccessError("Repository path is outside the allowed workspace")
        if not candidate.is_dir():
            raise RepositoryAccessError("Repository path does not exist or is not a directory")
        return candidate

    def inventory(self, root: Path) -> tuple[list[str], list[str]]:
        languages: set[str] = set()
        manifests: list[str] = []
        for path in iter_repository_files(root):
            language = LANGUAGE_MARKERS.get(path.suffix.lower())
            if language:
                languages.add(language)
            if path.name in MANIFEST_NAMES:
                manifests.append(path.relative_to(root).as_posix())
        return sorted(languages), sorted(manifests)

    @staticmethod
    def commit_sha(root: Path) -> str | None:
        metadata_sha = RepositoryScanner._git_metadata_sha(root)
        if metadata_sha:
            return metadata_sha
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            return result.stdout.strip()
        except (subprocess.SubprocessError, FileNotFoundError):
            return None

    @staticmethod
    def _git_metadata_sha(root: Path) -> str | None:
        """Read a normal checkout's HEAD without requiring Git in the runtime image."""
        git_dir = root / ".git"
        if not git_dir.is_dir():
            return None
        try:
            head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
            if RepositoryScanner._valid_git_sha(head):
                return head.lower()
            if not head.startswith("ref: "):
                return None
            reference = head.removeprefix("ref: ").strip()
            reference_path = (git_dir / reference).resolve()
            try:
                reference_path.relative_to(git_dir.resolve())
            except ValueError:
                return None
            if reference_path.is_file():
                value = reference_path.read_text(encoding="utf-8").strip()
                return value.lower() if RepositoryScanner._valid_git_sha(value) else None
            packed_refs = (git_dir / "packed-refs").read_text(encoding="utf-8")
            for line in packed_refs.splitlines():
                if line.startswith(("#", "^")):
                    continue
                fields = line.split()
                if len(fields) == 2 and fields[1] == reference:
                    sha = fields[0]
                    return sha.lower() if RepositoryScanner._valid_git_sha(sha) else None
        except (OSError, UnicodeDecodeError):
            return None
        return None

    @staticmethod
    def _valid_git_sha(value: str) -> bool:
        return bool(re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value))


def _is_relative_to(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


class DependencyAnalyzer:
    def analyze(self, root: Path, manifests: list[str]) -> list[Component]:
        components: list[Component] = []
        manifest_set = set(manifests)
        package_locks = [item for item in manifests if item.endswith("package-lock.json")]
        npm_lock_directories = {
            Path(item).parent.as_posix()
            for item in manifests
            if item.endswith(("package-lock.json", "yarn.lock", "pnpm-lock.yaml"))
        }
        for manifest in package_locks:
            components.extend(self._package_lock(root, manifest))
        for manifest in manifests:
            if not manifest.endswith("package.json"):
                continue
            if Path(manifest).parent.as_posix() not in npm_lock_directories:
                components.extend(self._package_json(root, manifest))

        for manifest in manifests:
            if manifest.endswith("requirements.txt"):
                components.extend(self._requirements(root, manifest))
            elif manifest.endswith("Pipfile.lock"):
                components.extend(self._pipfile_lock(root, manifest))
            elif manifest.endswith(("poetry.lock", "uv.lock")):
                components.extend(self._python_lock(root, manifest))
            elif manifest.endswith("pyproject.toml") and not self._nearby_lock(
                manifest, manifest_set, {"poetry.lock", "uv.lock"}
            ):
                components.extend(self._pyproject(root, manifest))
            elif manifest.endswith("go.sum"):
                components.extend(self._go_sum(root, manifest))
            elif manifest.endswith("go.mod") and not self._nearby_lock(
                manifest, manifest_set, {"go.sum"}
            ):
                components.extend(self._go_mod(root, manifest))
            elif manifest.endswith("Cargo.lock"):
                components.extend(self._cargo_lock(root, manifest))
            elif (
                manifest.endswith("Cargo.toml")
                and not self._nearby_lock(manifest, manifest_set, {"Cargo.lock"})
            ):
                components.extend(self._cargo_toml(root, manifest))
            elif manifest.endswith("Gemfile.lock"):
                components.extend(self._gemfile_lock(root, manifest))
            elif manifest.endswith("Gemfile") and not self._nearby_lock(
                manifest, manifest_set, {"Gemfile.lock"}
            ):
                components.extend(self._gemfile(root, manifest))
            elif manifest.endswith("pom.xml"):
                components.extend(self._pom(root, manifest))
            elif manifest.endswith(("build.gradle", "build.gradle.kts")):
                components.extend(self._gradle(root, manifest))
            elif manifest.endswith("gradle.lockfile"):
                components.extend(self._gradle_lockfile(root, manifest))
            elif manifest.endswith("yarn.lock") and not self._nearby_lock(
                manifest, manifest_set, {"package-lock.json"}
            ):
                components.extend(self._yarn_lock(root, manifest))
            elif manifest.endswith("pnpm-lock.yaml") and not self._nearby_lock(
                manifest, manifest_set, {"package-lock.json", "yarn.lock"}
            ):
                components.extend(self._pnpm_lock(root, manifest))
        return self._deduplicate(components)

    @staticmethod
    def _nearby_lock(relative: str, manifests: set[str], names: set[str]) -> bool:
        parent = Path(relative).parent
        return any((parent / name).as_posix() in manifests for name in names)

    @staticmethod
    def _read_json(path: Path) -> dict[str, Any]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _package_json(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_json(root / relative)
        components: list[Component] = []
        for field, development in (("dependencies", False), ("devDependencies", True)):
            declarations = payload.get(field, {})
            if not isinstance(declarations, dict):
                continue
            for name, version in declarations.items():
                clean = self._declared_version(str(version))
                components.append(
                    Component(
                        name=name,
                        version=clean,
                        ecosystem="npm",
                        purl=f"pkg:npm/{name}@{clean}",
                        direct=True,
                        development=development,
                        manifest_path=relative,
                    )
                )
        return components

    def _package_lock(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_json(root / relative)
        packages = payload.get("packages", {})
        root_package = packages.get("", {}) if isinstance(packages, dict) else {}
        if not isinstance(root_package, dict):
            root_package = {}
        direct_names = (
            set(root_package.get("dependencies", {}))
            | set(root_package.get("devDependencies", {}))
            | self._npm_direct_names(root, relative)
        )
        dev_names = set(root_package.get("devDependencies", {}))
        if isinstance(packages, dict) and any(packages):
            components_by_path: dict[str, Component] = {}
            metadata_by_path: dict[str, dict[str, Any]] = {}
            for package_path, metadata in packages.items():
                if not package_path or not isinstance(metadata, dict):
                    continue
                name = metadata.get("name") or package_path.rsplit("node_modules/", 1)[-1]
                version = str(metadata.get("version", "unknown"))
                components_by_path[package_path] = Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=f"pkg:npm/{name}@{version}",
                    direct=name in direct_names,
                    development=bool(metadata.get("dev", False) or name in dev_names),
                    manifest_path=relative,
                    hashes={"integrity": metadata["integrity"]}
                    if metadata.get("integrity")
                    else {},
                    dependency_graph_source="package-lock.json",
                )
                metadata_by_path[package_path] = metadata

            available_paths = set(components_by_path)
            for package_path, component in components_by_path.items():
                declared = metadata_by_path[package_path].get("dependencies", {})
                names = list(declared) if isinstance(declared, dict) else []
                resolved = [
                    self._resolve_npm_dependency_path(package_path, name, available_paths)
                    for name in names
                ]
                component.dependencies = sorted(
                    {
                        components_by_path[path].purl
                        for path in resolved
                        if path is not None and path in components_by_path
                    }
                )
                component.dependency_graph_complete = all(path is not None for path in resolved)
            return list(components_by_path.values())

        dependencies = payload.get("dependencies", {})
        if not isinstance(dependencies, dict):
            return []
        flattened: list[tuple[str, dict[str, Any]]] = []

        def collect(items: dict[str, Any]) -> None:
            for name, metadata in items.items():
                if not isinstance(metadata, dict):
                    continue
                flattened.append((name, metadata))
                nested = metadata.get("dependencies", {})
                if isinstance(nested, dict):
                    collect(nested)

        collect(dependencies)
        components = []
        for name, metadata in flattened:
            version = str(metadata.get("version", "unknown"))
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=f"pkg:npm/{name}@{version}",
                    direct=name in direct_names,
                    development=bool(metadata.get("dev", False) or name in dev_names),
                    manifest_path=relative,
                    hashes={"integrity": metadata["integrity"]}
                    if metadata.get("integrity")
                    else {},
                    dependency_graph_source="package-lock.json",
                )
            )
        purls_by_name: dict[str, set[str]] = {}
        for component in components:
            purls_by_name.setdefault(component.name, set()).add(component.purl)
        for component, (_, metadata) in zip(components, flattened, strict=True):
            required = metadata.get("requires", {})
            names = list(required) if isinstance(required, dict) else []
            resolved = [
                next(iter(purls_by_name[name]))
                for name in names
                if len(purls_by_name.get(name, set())) == 1
            ]
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(names)
        return components

    @staticmethod
    def _resolve_npm_dependency_path(
        package_path: str, dependency_name: str, available_paths: set[str]
    ) -> str | None:
        current = package_path.rstrip("/")
        candidates: list[str] = []
        if current:
            candidates.append(f"{current}/node_modules/{dependency_name}")
        parts = current.split("/") if current else []
        for index in range(len(parts), -1, -1):
            prefix = "/".join(parts[:index])
            candidate = f"{prefix}/node_modules/{dependency_name}".lstrip("/")
            candidates.append(candidate)
        return next((item for item in candidates if item in available_paths), None)

    def _requirements(self, root: Path, relative: str) -> list[Component]:
        components: list[Component] = []
        try:
            lines = (root / relative).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return components
        pattern = re.compile(
            r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*"
            r"(?:(==|===|~=|>=|<=|>|<)\s*([^;\s#]+))?"
        )
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            match = pattern.match(stripped)
            if not match:
                continue
            name, operator, declared = match.group(1), match.group(2), match.group(3)
            version = declared if operator in {"==", "==="} and declared else "unresolved"
            normalized = name.lower().replace("_", "-")
            components.append(
                Component(
                    name=normalized,
                    version=self._clean_version(version),
                    ecosystem="PyPI",
                    purl=f"pkg:pypi/{normalized}@{self._clean_version(version)}",
                    manifest_path=relative,
                )
            )
        return components

    def _pipfile_lock(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_json(root / relative)
        components: list[Component] = []
        for field, development in (("default", False), ("develop", True)):
            packages = payload.get(field, {})
            for name, metadata in packages.items() if isinstance(packages, dict) else []:
                declared = metadata.get("version", "") if isinstance(metadata, dict) else metadata
                version = self._declared_version(str(declared))
                normalized = name.lower().replace("_", "-")
                hashes = metadata.get("hashes", []) if isinstance(metadata, dict) else []
                components.append(
                    Component(
                        name=normalized,
                        version=version,
                        ecosystem="PyPI",
                        purl=f"pkg:pypi/{normalized}@{version}",
                        development=development,
                        manifest_path=relative,
                        hashes={"sha256": ",".join(str(item) for item in hashes)},
                    )
                )
        return components

    def _go_mod(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        components: list[Component] = []
        for name, version, indirect in re.findall(
            r"^\s*([\w./-]+)\s+(v[\w.+-]+)(\s+//\s+indirect)?\s*$",
            content,
            re.MULTILINE,
        ):
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Go",
                    purl=f"pkg:golang/{name}@{version}",
                    direct=not bool(indirect),
                    manifest_path=relative,
                )
            )
        return components

    def _go_sum(self, root: Path, relative: str) -> list[Component]:
        """Parses go.sum for the accurate resolved module set.

        go.sum records only a flat module/version/hash list, never dependency
        edges between modules; Go has no static file that records "A requires B"
        without running `go mod graph`, which this project does not execute
        against untrusted repository code. Direct/indirect status is still
        cross-referenced from the sibling go.mod when present.
        """
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        direct_names, indirect_names = self._go_mod_requirement_names(root, relative)
        versions: dict[str, str] = {}
        for line in content.splitlines():
            match = re.match(r"^([\w./-]+)\s+(v[\w.+-]+)(?:/go\.mod)?\s+h1:", line)
            if not match:
                continue
            name, version = match.group(1), match.group(2)
            versions[name] = version
        components: list[Component] = []
        for name, version in versions.items():
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Go",
                    purl=f"pkg:golang/{name}@{version}",
                    direct=name in direct_names or name not in indirect_names,
                    manifest_path=relative,
                    dependency_graph_source="go.sum",
                )
            )
        return components

    def _go_mod_requirement_names(
        self, root: Path, sum_relative: str
    ) -> tuple[set[str], set[str]]:
        manifest = root / Path(sum_relative).parent / "go.mod"
        try:
            content = manifest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return set(), set()
        direct: set[str] = set()
        indirect: set[str] = set()
        for name, _version, is_indirect in re.findall(
            r"^\s*([\w./-]+)\s+(v[\w.+-]+)(\s+//\s+indirect)?\s*$", content, re.MULTILINE
        ):
            (indirect if is_indirect else direct).add(name)
        return direct, indirect

    def _pyproject(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_toml(root / relative)
        components: list[Component] = []
        project = payload.get("project", {})
        if isinstance(project, dict):
            for declared in project.get("dependencies", []):
                component = self._python_declared_component(str(declared), relative, False)
                if component:
                    components.append(component)
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                for declarations in optional.values():
                    for declared in declarations if isinstance(declarations, list) else []:
                        component = self._python_declared_component(
                            str(declared), relative, True
                        )
                        if component:
                            components.append(component)
        poetry = payload.get("tool", {}).get("poetry", {}) if isinstance(
            payload.get("tool"), dict
        ) else {}
        if isinstance(poetry, dict):
            for field, development in (("dependencies", False), ("dev-dependencies", True)):
                declarations = poetry.get(field, {})
                for name, spec in declarations.items() if isinstance(declarations, dict) else []:
                    if name.lower() == "python":
                        continue
                    raw = spec if isinstance(spec, str) else spec.get("version", "")
                    version = self._declared_version(str(raw))
                    normalized = name.lower().replace("_", "-")
                    components.append(
                        Component(
                            name=normalized,
                            version=version,
                            ecosystem="PyPI",
                            purl=f"pkg:pypi/{normalized}@{version}",
                            development=development,
                            manifest_path=relative,
                        )
                    )
        return components

    def _python_lock(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_toml(root / relative)
        packages = [
            package
            for package in payload.get("package", [])
            if isinstance(package, dict) and package.get("name")
        ]
        direct_names = self._python_direct_names(root, relative)
        components: list[Component] = []
        for package in packages:
            name = str(package["name"]).lower().replace("_", "-")
            version = str(package.get("version", "unknown"))
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="PyPI",
                    purl=f"pkg:pypi/{name}@{version}",
                    direct=name in direct_names,
                    development=str(package.get("category", "")).lower() == "dev",
                    manifest_path=relative,
                    dependency_graph_source=Path(relative).name,
                )
            )
        by_key = {(item.name, item.version): item.purl for item in components}
        by_name: dict[str, set[str]] = {}
        for component in components:
            by_name.setdefault(component.name, set()).add(component.purl)
        for component, package in zip(components, packages, strict=True):
            declared = package.get("dependencies", {})
            references: list[tuple[str, str | None]] = []
            if isinstance(declared, dict):
                references = [
                    (str(name).lower().replace("_", "-"), None) for name in declared
                ]
            elif isinstance(declared, list):
                references = [
                    (
                        str(item.get("name", "")).lower().replace("_", "-"),
                        str(item.get("version")) if item.get("version") else None,
                    )
                    for item in declared
                    if isinstance(item, dict) and item.get("name")
                ]
            resolved: list[str] = []
            for name, version in references:
                purl = by_key.get((name, version)) if version else None
                if purl is None and len(by_name.get(name, set())) == 1:
                    purl = next(iter(by_name[name]))
                if purl:
                    resolved.append(purl)
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(references)
        return components

    def _python_direct_names(self, root: Path, lock_relative: str) -> set[str]:
        manifest = root / Path(lock_relative).parent / "pyproject.toml"
        payload = self._read_toml(manifest)
        names: set[str] = set()
        project = payload.get("project", {})
        if isinstance(project, dict):
            for declaration in project.get("dependencies", []):
                if match := re.match(r"^\s*([A-Za-z0-9_.-]+)", str(declaration)):
                    names.add(match.group(1).lower().replace("_", "-"))
        tool = payload.get("tool", {})
        poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
        if isinstance(poetry, dict):
            declarations = poetry.get("dependencies", {})
            if isinstance(declarations, dict):
                names.update(
                    str(name).lower().replace("_", "-")
                    for name in declarations
                    if str(name).lower() != "python"
                )
        return names

    def _cargo_toml(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        match = re.search(r"\[dependencies\](.*?)(?:\n\[|\Z)", content, re.DOTALL)
        if not match:
            return []
        components: list[Component] = []
        for name, version in re.findall(
            r'^([\w-]+)\s*=\s*["\']([^"\']+)', match.group(1), re.MULTILINE
        ):
            clean = self._declared_version(version)
            components.append(
                Component(
                    name=name,
                    version=clean,
                    ecosystem="crates.io",
                    purl=f"pkg:cargo/{name}@{clean}",
                    manifest_path=relative,
                )
            )
        return components

    def _cargo_lock(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_toml(root / relative)
        direct_names = self._cargo_direct_names(root, relative)
        package_records = [
            package
            for package in payload.get("package", [])
            if isinstance(package, dict) and package.get("name")
        ]
        components: list[Component] = []
        for package in package_records:
            name = str(package["name"])
            version = str(package.get("version", "unknown"))
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="crates.io",
                    purl=f"pkg:cargo/{name}@{version}",
                    direct=name in direct_names,
                    manifest_path=relative,
                    hashes={"checksum": str(package["checksum"])}
                    if package.get("checksum")
                    else {},
                    dependency_graph_source="Cargo.lock",
                )
            )
        by_key = {(item.name, item.version): item.purl for item in components}
        by_name: dict[str, set[str]] = {}
        for component in components:
            by_name.setdefault(component.name, set()).add(component.purl)
        for component, package in zip(components, package_records, strict=True):
            declared = package.get("dependencies", [])
            dependencies = declared if isinstance(declared, list) else []
            resolved: list[str] = []
            for raw in dependencies:
                match = re.match(r"^([^\s]+)(?:\s+([^\s(]+))?", str(raw))
                if not match:
                    continue
                name, version = match.groups()
                purl = by_key.get((name, version)) if version else None
                if purl is None and len(by_name.get(name, set())) == 1:
                    purl = next(iter(by_name[name]))
                if purl:
                    resolved.append(purl)
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(dependencies)
        return components

    def _cargo_direct_names(self, root: Path, lock_relative: str) -> set[str]:
        manifest = root / Path(lock_relative).parent / "Cargo.toml"
        payload = self._read_toml(manifest)
        names: set[str] = set()
        for field in ("dependencies", "dev-dependencies", "build-dependencies"):
            declarations = payload.get(field, {})
            if isinstance(declarations, dict):
                names.update(str(name) for name in declarations)
        return names

    def _gemfile_lock(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        direct_section = content.split("\nDEPENDENCIES\n", 1)
        direct_names = set()
        if len(direct_section) == 2:
            direct_names = {
                match.group(1)
                for line in direct_section[1].splitlines()
                if (match := re.match(r"^\s{2}([A-Za-z0-9_.-]+)", line))
            }
        specs = content.split("\n  specs:\n", 1)
        if len(specs) != 2:
            return []
        records: list[tuple[str, str, list[str]]] = []
        current: tuple[str, str, list[str]] | None = None
        for line in specs[1].split("\nPLATFORMS\n", 1)[0].splitlines():
            match = re.match(r"^\s{4}([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
            if match:
                current = (match.group(1), match.group(2), [])
                records.append(current)
                continue
            child = re.match(r"^\s{6,}([A-Za-z0-9_.-]+)(?:\s|$)", line)
            if child and current:
                current[2].append(child.group(1))
        components: list[Component] = []
        for name, version, _ in records:
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="RubyGems",
                    purl=f"pkg:gem/{name}@{version}",
                    direct=name in direct_names,
                    manifest_path=relative,
                    dependency_graph_source="Gemfile.lock",
                )
            )
        by_name: dict[str, set[str]] = {}
        for component in components:
            by_name.setdefault(component.name, set()).add(component.purl)
        for component, (_, _, dependency_names) in zip(
            components, records, strict=True
        ):
            resolved = [
                next(iter(by_name[name]))
                for name in dependency_names
                if len(by_name.get(name, set())) == 1
            ]
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(dependency_names)
        return components

    def _gemfile(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        components: list[Component] = []
        for name, _quote, spec in re.findall(
            r"^\s*gem\s+['\"]([A-Za-z0-9_.-]+)['\"]"
            r"(?:\s*,\s*(['\"])([^'\"]+)\2)?",
            content,
            re.MULTILINE,
        ):
            version = self._declared_version(spec)
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="RubyGems",
                    purl=f"pkg:gem/{name}@{version}",
                    manifest_path=relative,
                )
            )
        return components

    def _pom(self, root: Path, relative: str) -> list[Component]:
        try:
            tree = ET.parse(root / relative)
        except (OSError, ET.ParseError):
            return []
        document = tree.getroot()
        namespace = document.tag.partition("}")[0].lstrip("{")
        prefix = f"{{{namespace}}}" if namespace else ""
        properties = {
            child.tag.rsplit("}", 1)[-1]: child.text or ""
            for section in document.findall(f"{prefix}properties")
            for child in section
        }
        components: list[Component] = []
        for dependency in document.findall(f"{prefix}dependencies/{prefix}dependency"):
            group = dependency.findtext(f"{prefix}groupId", default="")
            artifact = dependency.findtext(f"{prefix}artifactId", default="")
            version = dependency.findtext(f"{prefix}version", default="unresolved")
            scope = dependency.findtext(f"{prefix}scope", default="compile")
            if version.startswith("${") and version.endswith("}"):
                version = properties.get(version[2:-1], "unresolved")
            if not artifact:
                continue
            name = f"{group}:{artifact}" if group else artifact
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Maven",
                    purl=f"pkg:maven/{group}/{artifact}@{version}",
                    development=scope == "test",
                    manifest_path=relative,
                )
            )
        return components

    def _gradle(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        pattern = re.compile(
            r"^\s*([A-Za-z][\w]*)\s*(?:\(|\s)\s*['\"]"
            r"([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]\s*\)?",
            re.MULTILINE,
        )
        components: list[Component] = []
        for configuration, group, artifact, version in pattern.findall(content):
            name = f"{group}:{artifact}"
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Maven",
                    purl=f"pkg:maven/{group}/{artifact}@{version}",
                    development="test" in configuration.lower(),
                    manifest_path=relative,
                )
            )
        return components

    def _gradle_lockfile(self, root: Path, relative: str) -> list[Component]:
        """Parses Gradle's per-configuration dependency lock state.

        Like go.sum, this is a flat resolved-version record per configuration,
        not a dependency graph: Gradle lockfiles do not record which locked
        artifact pulled in which other locked artifact.
        """
        try:
            lines = (root / relative).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return []
        components: list[Component] = []
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped == "empty=":
                continue
            match = re.match(
                r"^([^:]+):([^:]+):([^=]+)=([\w,]*)$", stripped
            )
            if not match:
                continue
            group, artifact, version, configurations = match.groups()
            name = f"{group}:{artifact}"
            configuration_names = configurations.split(",") if configurations else []
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Maven",
                    purl=f"pkg:maven/{group}/{artifact}@{version}",
                    development=all(
                        "test" in item.lower() for item in configuration_names
                    )
                    if configuration_names
                    else False,
                    manifest_path=relative,
                    dependency_graph_source="gradle.lockfile",
                )
            )
        return components

    def _yarn_lock(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        direct_names = self._npm_direct_names(root, relative)
        records: list[tuple[str, str, list[str]]] = []
        for block in re.split(r"\n\s*\n", content):
            lines = block.splitlines()
            if not lines or lines[0].startswith(("#", " ")):
                continue
            selector = lines[0].split(",", 1)[0].strip().rstrip(":").strip('"')
            if "@" not in selector:
                continue
            name = selector.rsplit("@", 1)[0]
            version_match = next(
                (
                    match
                    for line in lines[1:]
                    if (match := re.match(r'^\s+version\s+["\']?([^"\'\s]+)', line))
                ),
                None,
            )
            if version_match is None:
                continue
            version = version_match.group(1)
            dependency_names: list[str] = []
            in_dependencies = False
            for line in lines[1:]:
                if re.match(r"^\s{2}dependencies:\s*$", line):
                    in_dependencies = True
                    continue
                if in_dependencies:
                    match = re.match(r'^\s{4}([@A-Za-z0-9_.\-/]+)\s+["\']', line)
                    if match:
                        dependency_names.append(match.group(1))
                    elif line.strip():
                        in_dependencies = False
            records.append((name, version, dependency_names))
        components: list[Component] = []
        for name, version, _ in records:
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=f"pkg:npm/{name}@{version}",
                    direct=name in direct_names,
                    manifest_path=relative,
                    dependency_graph_source="yarn.lock",
                )
            )
        by_name: dict[str, set[str]] = {}
        for component in components:
            by_name.setdefault(component.name, set()).add(component.purl)
        for component, (_, _, dependency_names) in zip(
            components, records, strict=True
        ):
            resolved = [
                next(iter(by_name[name]))
                for name in dependency_names
                if len(by_name.get(name, set())) == 1
            ]
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(dependency_names)
        return components

    def _pnpm_lock(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
            payload = yaml.safe_load(content)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return []
        if not isinstance(payload, dict):
            return []
        direct_names = self._npm_direct_names(root, relative)
        dev_names: set[str] = set()
        package_json = self._read_json(root / Path(relative).parent / "package.json")
        if isinstance(package_json.get("devDependencies"), dict):
            dev_names = set(package_json["devDependencies"])
        package_records = payload.get("packages", {})
        snapshots = payload.get("snapshots", {})
        if not isinstance(package_records, dict):
            package_records = {}
        if not isinstance(snapshots, dict):
            snapshots = {}
        all_keys = list(dict.fromkeys([*package_records, *snapshots]))
        components: list[Component] = []
        records: list[tuple[str, str, dict[str, Any] | None]] = []
        for raw_key in all_keys:
            parsed = self._pnpm_package_key(str(raw_key))
            if parsed is None:
                continue
            name, version = parsed
            package_metadata = package_records.get(raw_key, {})
            snapshot_metadata = snapshots.get(raw_key)
            graph_metadata = (
                snapshot_metadata
                if isinstance(snapshot_metadata, dict)
                else package_metadata
                if isinstance(package_metadata, dict)
                and any(
                    field in package_metadata
                    for field in ("dependencies", "optionalDependencies")
                )
                else None
            )
            resolution = (
                package_metadata.get("resolution", {})
                if isinstance(package_metadata, dict)
                else {}
            )
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=f"pkg:npm/{name}@{version}",
                    direct=name in direct_names,
                    development=name in dev_names,
                    manifest_path=relative,
                    hashes={"integrity": str(resolution["integrity"])}
                    if isinstance(resolution, dict) and resolution.get("integrity")
                    else {},
                    dependency_graph_source="pnpm-lock.yaml",
                )
            )
            records.append((name, version, graph_metadata))
        by_key = {(item.name, item.version): item.purl for item in components}
        by_name: dict[str, set[str]] = {}
        for component in components:
            by_name.setdefault(component.name, set()).add(component.purl)
        for component, (_, _, metadata) in zip(components, records, strict=True):
            if metadata is None:
                continue
            dependencies: dict[str, Any] = {}
            for field in ("dependencies", "optionalDependencies"):
                declared = metadata.get(field, {})
                if isinstance(declared, dict):
                    dependencies.update(declared)
            resolved: list[str] = []
            for dependency_name, declaration in dependencies.items():
                raw_version = (
                    declaration.get("version", "")
                    if isinstance(declaration, dict)
                    else declaration
                )
                version = str(raw_version).split("(", 1)[0].lstrip("v")
                purl = by_key.get((str(dependency_name), version))
                if purl is None and len(by_name.get(str(dependency_name), set())) == 1:
                    purl = next(iter(by_name[str(dependency_name)]))
                if purl:
                    resolved.append(purl)
            component.dependencies = sorted(set(resolved))
            component.dependency_graph_complete = len(resolved) == len(dependencies)
        return components

    @staticmethod
    def _pnpm_package_key(raw_key: str) -> tuple[str, str] | None:
        key = raw_key.strip().strip("'\"").lstrip("/").split("(", 1)[0]
        if key.startswith("@") and key.count("/") >= 2 and "@" not in key[1:]:
            parts = key.split("/")
            name, version = "/".join(parts[:2]), parts[2]
        elif "@" in key:
            name, version = key.rsplit("@", 1)
        else:
            parts = key.rsplit("/", 1)
            if len(parts) != 2:
                return None
            name, version = parts
        version = version.lstrip("v")
        if not name or not re.match(r"^\d", version):
            return None
        return name, version

    def _npm_direct_names(self, root: Path, lock_relative: str) -> set[str]:
        package_json = root / Path(lock_relative).parent / "package.json"
        payload = self._read_json(package_json)
        return set(payload.get("dependencies", {})) | set(payload.get("devDependencies", {}))

    @staticmethod
    def _read_toml(path: Path) -> dict[str, Any]:
        try:
            with path.open("rb") as stream:
                return tomllib.load(stream)
        except (OSError, tomllib.TOMLDecodeError):
            return {}

    def _python_declared_component(
        self, declaration: str, relative: str, development: bool
    ) -> Component | None:
        match = re.match(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$", declaration)
        if not match:
            return None
        name, spec = match.groups()
        normalized = name.lower().replace("_", "-")
        version = self._declared_version(spec)
        return Component(
            name=normalized,
            version=version,
            ecosystem="PyPI",
            purl=f"pkg:pypi/{normalized}@{version}",
            development=development,
            manifest_path=relative,
        )

    @staticmethod
    def _clean_version(version: str) -> str:
        cleaned = re.sub(r"^[\s~^<>=v]+", "", version.strip())
        return cleaned or "unresolved"

    @staticmethod
    def _declared_version(declaration: str) -> str:
        value = declaration.strip()
        exact = re.fullmatch(r"(?:==|===|=)?\s*v?(\d+(?:\.\d+)*(?:[-+][\w.-]+)?)", value)
        return exact.group(1) if exact else "unresolved"

    @staticmethod
    def _deduplicate(components: list[Component]) -> list[Component]:
        by_key: dict[tuple[str, str, str], Component] = {}
        for component in components:
            key = (component.ecosystem, component.name.lower(), component.version)
            existing = by_key.get(key)
            if not existing:
                by_key[key] = component
                continue
            existing.direct = existing.direct or component.direct
            existing.development = existing.development and component.development
            existing.dependencies = sorted(
                set(existing.dependencies) | set(component.dependencies)
            )
            if component.dependency_graph_complete:
                existing.dependency_graph_complete = True
                existing.dependency_graph_source = component.dependency_graph_source
            existing.hashes.update(component.hashes)
        return sorted(by_key.values(), key=lambda item: (item.ecosystem, item.name, item.version))
