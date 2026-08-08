from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from hashlib import sha256
from uuid import NAMESPACE_URL, uuid5

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from kimi.domain import Component


class SBOMGenerator:
    def generate(
        self,
        repository_name: str,
        commit_sha: str | None,
        components: list[Component],
    ) -> dict:
        repository_version = commit_sha or "working-tree"
        serial = f"urn:uuid:{uuid5(NAMESPACE_URL, f'kimi:{repository_name}:{repository_version}')}"
        repository_ref = f"urn:kimi:repository:{repository_name}:{repository_version}"
        dependency_entries = [
            {
                "ref": repository_ref,
                "dependsOn": sorted(
                    component.purl for component in components if component.direct
                ),
            }
        ]
        dependency_entries.extend(
            {
                "ref": component.purl,
                "dependsOn": sorted(set(component.dependencies)),
            }
            for component in components
            if component.dependency_graph_complete
        )
        incomplete_refs = sorted(
            component.purl
            for component in components
            if not component.dependency_graph_complete
        )
        sbom = {
            "$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": serial,
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(UTC).isoformat(),
                "lifecycles": [{"phase": "pre-build"}],
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "KIMI",
                            "version": "0.1.0",
                        }
                    ]
                },
                "component": {
                    "type": "application",
                    "bom-ref": repository_ref,
                    "name": repository_name,
                    "version": repository_version,
                },
            },
            "components": [
                {
                    "type": "library",
                    "bom-ref": component.purl,
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                    "scope": "optional" if component.development else "required",
                    "properties": [
                        {"name": "kimi:direct", "value": str(component.direct).lower()},
                        {"name": "kimi:manifest", "value": component.manifest_path},
                        {
                            "name": "kimi:dependency-graph-complete",
                            "value": str(component.dependency_graph_complete).lower(),
                        },
                        {
                            "name": "kimi:dependency-graph-source",
                            "value": component.dependency_graph_source or "unknown",
                        },
                    ],
                }
                for component in components
            ],
            "dependencies": dependency_entries,
            "compositions": [
                {
                    "aggregate": "incomplete" if incomplete_refs else "complete",
                    "dependencies": incomplete_refs
                    if incomplete_refs
                    else sorted(component.purl for component in components),
                }
            ],
        }
        return sbom

    @staticmethod
    def validate(sbom: dict) -> dict:
        validator = JsonStrictValidator(SchemaVersion.V1_7)
        error = validator.validate_str(json.dumps(sbom))
        return {
            "provider": "cyclonedx-python-lib",
            "schema_version": "1.7",
            "status": "invalid" if error else "valid",
            "errors": [str(error)] if error else [],
        }

    def generate_spdx(
        self,
        repository_name: str,
        commit_sha: str | None,
        components: list[Component],
    ) -> dict:
        version = commit_sha or "working-tree"
        namespace_id = uuid5(NAMESPACE_URL, f"kimi:spdx:{repository_name}:{version}")
        root_id = "SPDXRef-RootPackage"
        package_ids = {
            component.purl: f"SPDXRef-Package-{sha256(component.purl.encode()).hexdigest()[:20]}"
            for component in components
        }
        packages = [
            {
                "name": repository_name,
                "SPDXID": root_id,
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "primaryPackagePurpose": "APPLICATION",
            }
        ]
        for component in components:
            package = {
                "name": component.name,
                "SPDXID": package_ids[component.purl],
                "versionInfo": component.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": self._spdx_license(component.licenses),
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": component.purl,
                    }
                ],
                "comment": (
                    f"Discovered in {component.manifest_path}; dependency graph evidence: "
                    f"{component.dependency_graph_source or 'unknown'}"
                ),
            }
            checksums = self._spdx_checksums(component.hashes)
            if checksums:
                package["checksums"] = checksums
            packages.append(package)

        relationships = [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": root_id,
            }
        ]
        relationships.extend(
            {
                "spdxElementId": root_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": package_ids[component.purl],
                "comment": "Direct dependency observed in repository manifest evidence.",
            }
            for component in components
            if component.direct
        )
        for component in components:
            if not component.dependency_graph_complete:
                continue
            relationships.extend(
                {
                    "spdxElementId": package_ids[component.purl],
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": package_ids[dependency],
                    "comment": "Dependency edge proven by lockfile or resolver evidence.",
                }
                for dependency in component.dependencies
                if dependency in package_ids
            )
        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{repository_name}-{version}",
            "documentNamespace": f"https://spdx.org/spdxdocs/kimi-{namespace_id}",
            "creationInfo": {
                "created": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "creators": ["Tool: KIMI-0.1.0"],
            },
            "documentDescribes": [root_id],
            "packages": packages,
            "relationships": relationships,
        }

    @staticmethod
    def validate_spdx(spdx: dict) -> dict:
        required = {
            "spdxVersion",
            "dataLicense",
            "SPDXID",
            "name",
            "documentNamespace",
            "creationInfo",
            "packages",
            "relationships",
        }
        errors = [f"Missing required field: {key}" for key in sorted(required - spdx.keys())]
        if spdx.get("spdxVersion") != "SPDX-2.3":
            errors.append("spdxVersion must be SPDX-2.3")
        packages = spdx.get("packages", [])
        identifiers = {
            item.get("SPDXID") for item in packages if isinstance(item, dict)
        } | {"SPDXRef-DOCUMENT"}
        if len(identifiers) != len(packages) + 1:
            errors.append("Package SPDX identifiers must be unique")
        for relationship in spdx.get("relationships", []):
            for key in ("spdxElementId", "relatedSpdxElement"):
                if relationship.get(key) not in identifiers:
                    errors.append(
                        f"Relationship references unknown element: {relationship.get(key)}"
                    )
        return {
            "provider": "kimi-spdx-validator",
            "schema_version": "SPDX-2.3",
            "status": "invalid" if errors else "valid",
            "errors": errors,
        }

    @staticmethod
    def _spdx_license(licenses: list[str]) -> str:
        valid = [item.strip() for item in licenses if re.fullmatch(r"[A-Za-z0-9.+-]+", item)]
        return " AND ".join(sorted(set(valid))) if valid else "NOASSERTION"

    @staticmethod
    def _spdx_checksums(hashes: dict[str, str]) -> list[dict[str, str]]:
        algorithms = {"sha1": "SHA1", "sha256": "SHA256", "sha512": "SHA512", "md5": "MD5"}
        return [
            {"algorithm": algorithms[name.lower()], "checksumValue": value.lower()}
            for name, value in sorted(hashes.items())
            if name.lower() in algorithms and re.fullmatch(r"[0-9a-fA-F]+", value)
        ]
