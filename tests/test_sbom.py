from uuid import UUID

from kimi.domain import Component
from kimi.services.sbom import SBOMGenerator


def test_sbom_has_valid_transitive_dependency_graph() -> None:
    direct = Component(
        name="direct",
        version="1.0.0",
        ecosystem="npm",
        purl="pkg:npm/direct@1.0.0",
        direct=True,
        manifest_path="package-lock.json",
        dependencies=["pkg:npm/transitive@2.0.0"],
        dependency_graph_complete=True,
        dependency_graph_source="package-lock.json",
    )
    transitive = Component(
        name="transitive",
        version="2.0.0",
        ecosystem="npm",
        purl="pkg:npm/transitive@2.0.0",
        direct=False,
        manifest_path="package-lock.json",
        dependency_graph_complete=True,
        dependency_graph_source="package-lock.json",
    )

    sbom = SBOMGenerator().generate("checkout", "abc123", [direct, transitive])

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.7"
    UUID(sbom["serialNumber"].removeprefix("urn:uuid:"))
    repository_ref = sbom["metadata"]["component"]["bom-ref"]
    root_edge = next(item for item in sbom["dependencies"] if item["ref"] == repository_ref)
    assert root_edge["dependsOn"] == [direct.purl]
    direct_edge = next(item for item in sbom["dependencies"] if item["ref"] == direct.purl)
    transitive_edge = next(
        item for item in sbom["dependencies"] if item["ref"] == transitive.purl
    )
    assert direct_edge["dependsOn"] == [transitive.purl]
    assert transitive_edge["dependsOn"] == []
    assert sbom["compositions"][0]["aggregate"] == "complete"
    assert SBOMGenerator.validate(sbom)["status"] == "valid"


def test_sbom_omits_unknown_edges_and_declares_incomplete_composition() -> None:
    unknown = Component(
        name="unknown",
        version="unresolved",
        ecosystem="PyPI",
        purl="pkg:pypi/unknown@unresolved",
        manifest_path="requirements.txt",
    )

    sbom = SBOMGenerator().generate("checkout", None, [unknown])

    assert all(item["ref"] != unknown.purl for item in sbom["dependencies"])
    assert sbom["compositions"] == [
        {"aggregate": "incomplete", "dependencies": [unknown.purl]}
    ]
    assert SBOMGenerator.validate(sbom)["status"] == "valid"


def test_sbom_validator_rejects_invalid_component_type() -> None:
    sbom = SBOMGenerator().generate("checkout", None, [])
    sbom["metadata"]["component"]["type"] = "not-a-component-type"
    validation = SBOMGenerator.validate(sbom)

    assert validation["status"] == "invalid"
    assert validation["errors"]


def test_spdx_23_generation_contains_packages_and_proven_edges() -> None:
    parent = Component(
        name="parent",
        version="1.0.0",
        ecosystem="npm",
        purl="pkg:npm/parent@1.0.0",
        manifest_path="package-lock.json",
        direct=True,
        licenses=["MIT"],
        dependencies=["pkg:npm/child@2.0.0"],
        dependency_graph_complete=True,
        dependency_graph_source="package-lock.json",
    )
    child = Component(
        name="child",
        version="2.0.0",
        ecosystem="npm",
        purl="pkg:npm/child@2.0.0",
        manifest_path="package-lock.json",
        direct=False,
        dependency_graph_complete=True,
        dependency_graph_source="package-lock.json",
    )

    spdx = SBOMGenerator().generate_spdx("demo", "abc123", [parent, child])

    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert SBOMGenerator.validate_spdx(spdx)["status"] == "valid"
    assert len(spdx["packages"]) == 3
    assert sum(
        relationship["relationshipType"] == "DEPENDS_ON"
        for relationship in spdx["relationships"]
    ) == 2
