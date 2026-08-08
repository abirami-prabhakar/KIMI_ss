from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from kimi.domain import ArtifactRecord, ScanReport
from kimi.storage import SQLiteStore

MEDIA_TYPES = {
    "cyclonedx": "application/vnd.cyclonedx+json",
    "spdx": "application/spdx+json",
    "compliance": "application/vnd.kimi.compliance+json",
    "executive_report": "application/vnd.kimi.executive-report+json",
}


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    encoded_type = payload_type.encode()
    return (
        b"DSSEv1 "
        + str(len(encoded_type)).encode()
        + b" "
        + encoded_type
        + b" "
        + str(len(payload)).encode()
        + b" "
        + payload
    )


class Ed25519DSSESigner:
    def __init__(self, private_key_pem_b64: str = "") -> None:
        self.private_key: Ed25519PrivateKey | None = None
        if private_key_pem_b64:
            raw = base64.b64decode(private_key_pem_b64, validate=True)
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Artifact signing key must be an Ed25519 private key")
            self.private_key = key

    @property
    def configured(self) -> bool:
        return self.private_key is not None

    @property
    def key_id(self) -> str | None:
        if not self.private_key:
            return None
        public = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return hashlib.sha256(public).hexdigest()

    def sign(self, payload_type: str, payload: bytes) -> dict[str, Any] | None:
        if not self.private_key:
            return None
        signature = self.private_key.sign(dsse_pae(payload_type, payload))
        public = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return {
            "payload": base64.b64encode(payload).decode(),
            "payloadType": payload_type,
            "signatures": [
                {
                    "keyid": self.key_id,
                    "sig": base64.b64encode(signature).decode(),
                    "algorithm": "ed25519",
                    "publicKey": base64.b64encode(public).decode(),
                }
            ],
        }

    @staticmethod
    def verify(envelope: dict[str, Any], expected_sha256: str | None = None) -> dict[str, Any]:
        try:
            payload = base64.b64decode(envelope["payload"], validate=True)
            payload_type = str(envelope["payloadType"])
            signature = envelope["signatures"][0]
            public_raw = base64.b64decode(signature["publicKey"], validate=True)
            signature_raw = base64.b64decode(signature["sig"], validate=True)
            key_id = hashlib.sha256(public_raw).hexdigest()
            if key_id != signature.get("keyid"):
                raise ValueError("DSSE key identifier does not match the public key")
            Ed25519PublicKey.from_public_bytes(public_raw).verify(
                signature_raw, dsse_pae(payload_type, payload)
            )
            digest = hashlib.sha256(payload).hexdigest()
            if expected_sha256 and digest != expected_sha256:
                raise ValueError("Verified DSSE payload does not match the artifact digest")
            parsed = json.loads(payload)
            if not isinstance(parsed, dict):
                raise ValueError("Signed artifact payload must be a JSON object")
            return {"valid": True, "key_id": key_id, "sha256": digest, "payload": parsed}
        except (
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            InvalidSignature,
            json.JSONDecodeError,
        ) as exc:
            return {"valid": False, "error": type(exc).__name__, "detail": str(exc)[:240]}


class ArtifactPublisher:
    def __init__(self, store: SQLiteStore, signer: Ed25519DSSESigner) -> None:
        self.store = store
        self.signer = signer

    def publish(self, report: ScanReport, kind: str, payload: dict[str, Any]) -> ArtifactRecord:
        media_type = MEDIA_TYPES[kind]
        serialized = canonical_json(payload)
        digest = hashlib.sha256(serialized).hexdigest()
        envelope = self.signer.sign(media_type, serialized)
        artifact = ArtifactRecord(
            organization_id=report.organization_id,
            scan_id=report.id,
            repository_name=report.repository_name,
            kind=kind,
            media_type=media_type,
            sha256=digest,
            payload=payload,
            dsse_envelope=envelope,
            signature_status="signed" if envelope else "unsigned",
            signer_key_id=self.signer.key_id,
        )
        return self.store.publish_artifact(artifact)
