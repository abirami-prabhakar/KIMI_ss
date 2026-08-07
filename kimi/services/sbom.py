from __future__ import annotations

from datetime import UTC, datetime

from kimi.domain import Component


class SBOMGenerator:
    def generate(
        self,
        repository_name: str,
        commit_sha: str | None,
        components: list[Component],
    ) -> dict:
        serial = f"urn:uuid:kimi-{repository_name}-{commit_sha or 'working-tree'}"
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": serial,
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(UTC).isoformat(),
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
                    "name": repository_name,
                    "version": commit_sha or "working-tree",
                },
            },
            "components": [
                {
                    "type": "library",
                    "bom-ref": component.purl,
                    "group": "",
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                    "scope": "optional" if component.development else "required",
                    "properties": [
                        {"name": "kimi:direct", "value": str(component.direct).lower()},
                        {"name": "kimi:manifest", "value": component.manifest_path},
                    ],
                }
                for component in components
            ],
            "dependencies": [{"ref": component.purl, "dependsOn": []} for component in components],
        }
