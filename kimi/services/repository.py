from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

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
    "requirements.txt",
    "pyproject.toml",
    "pom.xml",
    "go.mod",
    "Cargo.toml",
    "Gemfile",
}

IGNORED_PARTS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}


class RepositoryAccessError(ValueError):
    pass


class RepositoryScanner:
    def __init__(self, allowed_root: Path) -> None:
        self.allowed_root = allowed_root.resolve()

    def resolve(self, requested_path: str) -> Path:
        candidate = Path(requested_path)
        if not candidate.is_absolute():
            candidate = self.allowed_root / candidate
        candidate = candidate.resolve()
        try:
            candidate.relative_to(self.allowed_root)
        except ValueError as exc:
            raise RepositoryAccessError("Repository path is outside the allowed workspace") from exc
        if not candidate.is_dir():
            raise RepositoryAccessError("Repository path does not exist or is not a directory")
        return candidate

    def inventory(self, root: Path) -> tuple[list[str], list[str]]:
        languages: set[str] = set()
        manifests: list[str] = []
        for path in root.rglob("*"):
            if any(part in IGNORED_PARTS for part in path.parts):
                continue
            if not path.is_file():
                continue
            language = LANGUAGE_MARKERS.get(path.suffix.lower())
            if language:
                languages.add(language)
            if path.name in MANIFEST_NAMES:
                manifests.append(path.relative_to(root).as_posix())
        return sorted(languages), sorted(manifests)

    @staticmethod
    def commit_sha(root: Path) -> str | None:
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


class DependencyAnalyzer:
    def analyze(self, root: Path, manifests: list[str]) -> list[Component]:
        components: list[Component] = []
        manifest_set = set(manifests)
        package_locks = [item for item in manifests if item.endswith("package-lock.json")]
        lock_directories = {Path(item).parent.as_posix() for item in package_locks}
        for manifest in package_locks:
            components.extend(self._package_lock(root, manifest))
        for manifest in manifests:
            if not manifest.endswith("package.json"):
                continue
            if Path(manifest).parent.as_posix() not in lock_directories:
                components.extend(self._package_json(root, manifest))

        for manifest in manifests:
            if manifest.endswith("requirements.txt"):
                components.extend(self._requirements(root, manifest))
            elif manifest.endswith("go.mod"):
                components.extend(self._go_mod(root, manifest))
            elif (
                manifest.endswith("Cargo.toml")
                and manifest.replace("Cargo.toml", "Cargo.lock") not in manifest_set
            ):
                components.extend(self._cargo_toml(root, manifest))
        return self._deduplicate(components)

    @staticmethod
    def _read_json(path: Path) -> dict[str, Any]:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _package_json(self, root: Path, relative: str) -> list[Component]:
        payload = self._read_json(root / relative)
        components: list[Component] = []
        for field, development in (("dependencies", False), ("devDependencies", True)):
            for name, version in payload.get(field, {}).items():
                clean = self._clean_version(str(version))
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
        components: list[Component] = []
        packages = payload.get("packages", {})
        root_package = packages.get("", {}) if isinstance(packages, dict) else {}
        direct_names = set(root_package.get("dependencies", {})) | set(
            root_package.get("devDependencies", {})
        )
        dev_names = set(root_package.get("devDependencies", {}))
        for package_path, metadata in packages.items() if isinstance(packages, dict) else []:
            if not package_path or not isinstance(metadata, dict):
                continue
            name = metadata.get("name") or package_path.rsplit("node_modules/", 1)[-1]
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
                )
            )
        if not components:
            dependencies = payload.get("dependencies", {})
            for name, metadata in dependencies.items() if isinstance(dependencies, dict) else []:
                version = (
                    str(metadata.get("version", "unknown"))
                    if isinstance(metadata, dict)
                    else "unknown"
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
                    )
                )
        return components

    def _requirements(self, root: Path, relative: str) -> list[Component]:
        components: list[Component] = []
        try:
            lines = (root / relative).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return components
        pattern = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:==|~=|>=|<=|>|<)?\s*([^;\s#]+)?")
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            match = pattern.match(stripped)
            if not match:
                continue
            name, version = match.group(1), match.group(2) or "unresolved"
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

    def _go_mod(self, root: Path, relative: str) -> list[Component]:
        try:
            content = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        components: list[Component] = []
        for name, version in re.findall(r"^\s*([\w./-]+)\s+(v[\w.+-]+)", content, re.MULTILINE):
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Go",
                    purl=f"pkg:golang/{name}@{version}",
                    manifest_path=relative,
                )
            )
        return components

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
            clean = self._clean_version(version)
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

    @staticmethod
    def _clean_version(version: str) -> str:
        cleaned = re.sub(r"^[\s~^<>=v]+", "", version.strip())
        return cleaned or "unresolved"

    @staticmethod
    def _deduplicate(components: list[Component]) -> list[Component]:
        by_key: dict[tuple[str, str, str], Component] = {}
        for component in components:
            key = (component.ecosystem, component.name.lower(), component.version)
            existing = by_key.get(key)
            if not existing or (component.direct and not existing.direct):
                by_key[key] = component
        return sorted(by_key.values(), key=lambda item: (item.ecosystem, item.name, item.version))
