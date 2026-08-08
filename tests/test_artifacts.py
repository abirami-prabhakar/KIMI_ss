import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kimi.domain import ScanReport
from kimi.services.artifacts import ArtifactPublisher, Ed25519DSSESigner
from kimi.storage import SQLiteStore


def encoded_private_key() -> str:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return base64.b64encode(pem).decode()


def test_signed_artifact_is_immutable_and_verifiable(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    signer = Ed25519DSSESigner(encoded_private_key())
    publisher = ArtifactPublisher(store, signer)
    report = ScanReport(
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=str(tmp_path),
    )

    first = publisher.publish(report, "spdx", {"spdxVersion": "SPDX-2.3"})
    duplicate = publisher.publish(report, "spdx", {"spdxVersion": "SPDX-2.3"})

    assert first.id == duplicate.id
    assert first.signature_status == "signed"
    verification = signer.verify(first.dsse_envelope or {}, first.sha256)
    assert verification["valid"] is True
    assert verification["payload"] == {"spdxVersion": "SPDX-2.3"}
    assert len(store.list_artifacts("tenant-a", report.id)) == 1


def test_tampered_artifact_envelope_is_rejected() -> None:
    signer = Ed25519DSSESigner(encoded_private_key())
    envelope = signer.sign("application/spdx+json", b'{"value":1}')
    assert envelope is not None
    envelope["payload"] = base64.b64encode(b'{"value":2}').decode()

    assert signer.verify(envelope)["valid"] is False


def test_unsigned_publication_is_explicit(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    publisher = ArtifactPublisher(store, Ed25519DSSESigner())
    report = ScanReport(
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=str(tmp_path),
    )

    artifact = publisher.publish(report, "cyclonedx", {"bomFormat": "CycloneDX"})

    assert artifact.signature_status == "unsigned"
    assert artifact.dsse_envelope is None
