"""Data models and canonical serialization helpers for SecureLabBLE Gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any


HEX_128BIT_RE = re.compile(r"^[0-9a-fA-F]{32}$")
MAC_ADDRESS_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
VALID_DEVICE_TYPES = frozenset(
    {"storage-cabinet", "environmental-sensor", "equipment-controller"}
)
# Separation of duties (§11.3): ordinary operational roles (lab-operator,
# technician, auditor) must not perform Gateway administrative mutations.
AUTHORIZED_GATEWAY_ADMIN_ROLES = frozenset(
    {"gateway-admin", "incident-responder"}
)


class DeviceOperationalStatus(str, Enum):
    ACTIVE = "active"
    MAINTENANCE = "maintenance"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    QUARANTINED = "quarantined"  # optional §16.1


class CredentialStatus(str, Enum):
    VALID = "valid"
    EXPIRED = "expired"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object deterministically for signing/verifying."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_128bit_id(value: str) -> str:
    """Validate a stable 128-bit hex identifier (never a raw Bluetooth MAC address — §7.1)."""
    if not isinstance(value, str):
        raise ValueError("Identifier must be a string.")
    cleaned = value.strip()
    if MAC_ADDRESS_RE.match(cleaned):
        raise ValueError(
            "Device/user identifier must not be derived directly from a Bluetooth MAC address."
        )
    if not HEX_128BIT_RE.match(cleaned):
        raise ValueError("Identifier must be a 128-bit hex string (32 hex chars).")
    return cleaned.lower()


@dataclass
class RegisteredDevice:
    """Protected device entry maintained by the Security Gateway (§5, §18.3)."""

    device_id: str
    name: str
    device_type: str
    cert_fingerprint: str
    ble_address: str | None = None
    cert_serial: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    credential_status: str = CredentialStatus.VALID.value
    status: str = DeviceOperationalStatus.ACTIVE.value
    applied_policy_version: int = 0
    applied_revocation_version: int = 0
    last_sync_at: str | None = None
    registered_at: str = field(default_factory=utc_now_iso)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "name": self.name,
            "device_type": self.device_type,
            "cert_fingerprint": self.cert_fingerprint,
            "ble_address": self.ble_address,
            "cert_serial": self.cert_serial,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "credential_status": self.credential_status,
            "status": self.status,
            "applied_policy_version": self.applied_policy_version,
            "applied_revocation_version": self.applied_revocation_version,
            "last_sync_at": self.last_sync_at,
            "registered_at": self.registered_at,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RegisteredDevice:
        return cls(
            device_id=validate_128bit_id(data["device_id"]),
            name=str(data["name"]),
            device_type=str(data["device_type"]),
            cert_fingerprint=str(data["cert_fingerprint"]).lower(),
            ble_address=data.get("ble_address"),
            cert_serial=data.get("cert_serial"),
            not_before=data.get("not_before"),
            not_after=data.get("not_after"),
            credential_status=str(data.get("credential_status", CredentialStatus.UNKNOWN.value)),
            status=str(data.get("status", DeviceOperationalStatus.ACTIVE.value)),
            applied_policy_version=int(data.get("applied_policy_version", 0)),
            applied_revocation_version=int(data.get("applied_revocation_version", 0)),
            last_sync_at=data.get("last_sync_at"),
            registered_at=str(data.get("registered_at", utc_now_iso())),
            notes=str(data.get("notes", "")),
        )


@dataclass
class RegisteredUser:
    """Known user identity tracked by the Security Gateway (§5)."""

    user_id: str
    username: str
    roles: list[str]
    cert_fingerprint: str
    cert_serial: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    credential_status: str = CredentialStatus.VALID.value
    registered_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "username": self.username,
            "roles": list(self.roles),
            "cert_fingerprint": self.cert_fingerprint,
            "cert_serial": self.cert_serial,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "credential_status": self.credential_status,
            "registered_at": self.registered_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RegisteredUser:
        return cls(
            user_id=validate_128bit_id(data["user_id"]),
            username=str(data["username"]),
            roles=[str(r) for r in data.get("roles", [])],
            cert_fingerprint=str(data["cert_fingerprint"]).lower(),
            cert_serial=data.get("cert_serial"),
            not_before=data.get("not_before"),
            not_after=data.get("not_after"),
            credential_status=str(data.get("credential_status", CredentialStatus.UNKNOWN.value)),
            registered_at=str(data.get("registered_at", utc_now_iso())),
        )


@dataclass
class SignedBundle:
    """Signed, versioned policy or revocation bundle envelope (§7.4, §11).

    The signature is computed with ECDSA P-256 + SHA-256 over the canonical JSON
    representation of the unsigned body:
    `{bundle_type, version, issued_at, expires_at, issuer_id, payload}`.
    """

    bundle_type: str  # "policy" | "revocation"
    version: int
    issued_at: str
    issuer_id: str
    payload: dict[str, Any]
    signature: str  # Base64-encoded DER ECDSA signature
    expires_at: str | None = None

    def unsigned_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "bundle_type": self.bundle_type,
            "version": self.version,
            "issued_at": self.issued_at,
            "issuer_id": self.issuer_id,
            "payload": self.payload,
        }
        if self.expires_at is not None:
            body["expires_at"] = self.expires_at
        return body

    def payload_digest(self) -> str:
        return sha256_hex(canonical_json_bytes(self.unsigned_body()))

    def to_dict(self) -> dict[str, Any]:
        data = self.unsigned_body()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedBundle:
        if not isinstance(data, dict):
            raise ValueError("Bundle must be a JSON object.")
        bundle_type = str(data.get("bundle_type", "")).lower()
        if bundle_type not in {"policy", "revocation"}:
            raise ValueError(f"Unsupported bundle_type: '{bundle_type}'.")
        version = data.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
            raise ValueError("Bundle 'version' must be a positive integer.")
        issued_at = data.get("issued_at")
        issuer_id = data.get("issuer_id")
        payload = data.get("payload")
        signature = data.get("signature")
        if not issued_at or not issuer_id or not isinstance(payload, dict) or not signature:
            raise ValueError("Bundle missing required fields.")
        expires_at = data.get("expires_at")
        return cls(
            bundle_type=bundle_type,
            version=version,
            issued_at=str(issued_at),
            issuer_id=str(issuer_id),
            payload=payload,
            signature=str(signature),
            expires_at=str(expires_at) if expires_at is not None else None,
        )
