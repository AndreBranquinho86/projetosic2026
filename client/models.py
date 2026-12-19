"""Data models, roles, identifiers, and operation definitions for SecureLabBLE Client."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import re
import secrets
from typing import Any


HEX_128BIT_RE = re.compile(r"^[0-9a-fA-F]{32}$")
MAC_ADDRESS_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


class Role(str, Enum):
    """Mandatory and optional RBAC roles defined in SecureLabBLE §3."""

    LAB_OPERATOR = "lab-operator"
    TECHNICIAN = "technician"
    AUDITOR = "auditor"
    INCIDENT_RESPONDER = "incident-responder"  # optional role


# §8: technician MUST use a second factor (TOTP); incident-responder is recommended.
ROLES_REQUIRING_TOTP: frozenset[Role] = frozenset({Role.TECHNICIAN})
ROLES_RECOMMENDING_TOTP: frozenset[Role] = frozenset({Role.INCIDENT_RESPONDER})


class DeviceType(str, Enum):
    """Protected laboratory device types from §3."""

    STORAGE_CABINET = "storage-cabinet"
    ENVIRONMENTAL_SENSOR = "environmental-sensor"
    EQUIPMENT_CONTROLLER = "equipment-controller"


# Operations defined in §3 for each device type.
DEVICE_OPERATIONS: dict[str, tuple[str, ...]] = {
    DeviceType.STORAGE_CABINET.value: ("status", "unlock", "lock"),
    DeviceType.ENVIRONMENTAL_SENSOR.value: (
        "read-current",
        "read-history",
        "configure-thresholds",
    ),
    DeviceType.EQUIPMENT_CONTROLLER.value: (
        "status",
        "start",
        "stop",
        "maintenance-mode",
    ),
}

# Advisory UI mapping only — NEVER used for security enforcement.
# Final Policy Decision Point (PDP) and Policy Enforcement Point (PEP) live on each device (§11.2).
UI_SUGGESTED_ACTIONS_BY_ROLE: dict[Role, dict[str, tuple[str, ...]]] = {
    Role.LAB_OPERATOR: {
        DeviceType.STORAGE_CABINET.value: ("status", "unlock", "lock"),
        DeviceType.ENVIRONMENTAL_SENSOR.value: ("read-current", "read-history"),
        DeviceType.EQUIPMENT_CONTROLLER.value: ("status", "start", "stop"),
    },
    Role.TECHNICIAN: {
        DeviceType.STORAGE_CABINET.value: ("status", "lock"),
        DeviceType.ENVIRONMENTAL_SENSOR.value: (
            "read-current",
            "read-history",
            "configure-thresholds",
        ),
        DeviceType.EQUIPMENT_CONTROLLER.value: ("status", "maintenance-mode"),
    },
    Role.AUDITOR: {
        DeviceType.STORAGE_CABINET.value: ("status",),
        DeviceType.ENVIRONMENTAL_SENSOR.value: ("read-current", "read-history"),
        DeviceType.EQUIPMENT_CONTROLLER.value: ("status",),
    },
    Role.INCIDENT_RESPONDER: {
        DeviceType.STORAGE_CABINET.value: ("status",),
        DeviceType.ENVIRONMENTAL_SENSOR.value: ("read-current",),
        DeviceType.EQUIPMENT_CONTROLLER.value: ("status",),
    },
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def generate_128bit_id() -> str:
    """Generate a random stable 128-bit identifier (32 lowercase hex chars)."""
    return secrets.token_hex(16)


def validate_128bit_id(value: str) -> str:
    """Validate and normalize a 128-bit identifier (§7.1).

    Explicitly rejects Bluetooth MAC addresses and malformed IDs.
    """
    if not isinstance(value, str):
        raise ValueError("Identifier must be a string.")
    cleaned = value.strip()
    if MAC_ADDRESS_RE.match(cleaned):
        raise ValueError(
            "Identifier must not be derived directly from a Bluetooth MAC address."
        )
    if not HEX_128BIT_RE.match(cleaned):
        raise ValueError("Identifier must be a 128-bit hex string (32 hex characters).")
    return cleaned.lower()


def parse_role(value: str | Role) -> Role:
    """Parse a role string (case-insensitive) into a Role enum."""
    if isinstance(value, Role):
        return value
    if not isinstance(value, str):
        raise ValueError("Role must be a string.")
    normalized = value.strip().lower().replace("_", "-").replace(" ", "-")
    try:
        return Role(normalized)
    except ValueError as exc:
        valid = ", ".join(r.value for r in Role)
        raise ValueError(f"Unknown role '{value}'. Valid roles: {valid}.") from exc


@dataclass
class UserRecord:
    """Persistent user record stored locally outside the Git repository."""

    user_id: str
    username: str
    roles: list[str]
    password_hash: str
    password_salt: str
    kdf_params: dict[str, int]
    totp_enabled: bool = False
    totp_secret_encrypted: dict[str, Any] | None = None
    last_totp_step: int | None = None
    failed_attempts: int = 0
    backoff_until: float = 0.0
    lockout_until: float = 0.0
    active: bool = True
    cert_path: str | None = None
    encrypted_key_path: str | None = None
    grant_paths: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def has_role(self, role: Role) -> bool:
        return role.value in self.roles

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "username": self.username,
            "roles": list(self.roles),
            "password_hash": self.password_hash,
            "password_salt": self.password_salt,
            "kdf_params": dict(self.kdf_params),
            "totp_enabled": self.totp_enabled,
            "totp_secret_encrypted": self.totp_secret_encrypted,
            "last_totp_step": self.last_totp_step,
            "failed_attempts": self.failed_attempts,
            "backoff_until": self.backoff_until,
            "lockout_until": self.lockout_until,
            "active": self.active,
            "cert_path": self.cert_path,
            "encrypted_key_path": self.encrypted_key_path,
            "grant_paths": list(self.grant_paths),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_public_dict(self) -> dict[str, Any]:
        """Return a sanitized summary without password hashes, salts, or encrypted blobs."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "roles": list(self.roles),
            "totp_enabled": self.totp_enabled,
            "active": self.active,
            "failed_attempts": self.failed_attempts,
            "cert_path": self.cert_path,
            "encrypted_key_configured": self.encrypted_key_path is not None,
            "grant_count": len(self.grant_paths),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UserRecord:
        return cls(
            user_id=validate_128bit_id(data["user_id"]),
            username=str(data["username"]),
            roles=[parse_role(r).value for r in data.get("roles", [])],
            password_hash=str(data["password_hash"]),
            password_salt=str(data["password_salt"]),
            kdf_params=dict(data["kdf_params"]),
            totp_enabled=bool(data.get("totp_enabled", False)),
            totp_secret_encrypted=data.get("totp_secret_encrypted"),
            last_totp_step=data.get("last_totp_step"),
            failed_attempts=int(data.get("failed_attempts", 0)),
            backoff_until=float(data.get("backoff_until", 0.0)),
            lockout_until=float(data.get("lockout_until", 0.0)),
            active=bool(data.get("active", True)),
            cert_path=data.get("cert_path"),
            encrypted_key_path=data.get("encrypted_key_path"),
            grant_paths=list(data.get("grant_paths", [])),
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


@dataclass
class AuthSession:
    """In-memory authenticated local session (§8).

    Sensitive key material is stored in a mutable bytearray so logout() can overwrite it.
    """

    session_id: str
    user_id: str
    username: str
    active_role: Role
    available_roles: tuple[Role, ...]
    totp_verified: bool
    authenticated_at: float
    cert_path: str | None = None
    grant_paths: tuple[str, ...] = ()
    private_key_material: bytearray | None = None
    active: bool = True

    def ensure_active(self) -> None:
        if not self.active:
            raise RuntimeError("Local authentication session is no longer active.")


@dataclass
class PublicDeviceStatus:
    """Non-sensitive information read from BLE Public Status characteristic (§9.1)."""

    protocol_version: str = "unknown"
    device_type: str = "unknown"
    truncated_id: str = "unknown"
    quarantined: bool | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveredDevice:
    """BLE device discovered during scanning (RSSI is informational only — §6.3)."""

    address: str
    name: str
    rssi: int | None
    service_uuids: tuple[str, ...]
    public_status: PublicDeviceStatus | None = None


@dataclass
class BleSessionInfo:
    """Metadata about the active secure application session."""

    state: str  # disconnected | handshaking | established | closed | failed
    session_id: str | None = None
    peer_device_id: str | None = None
    peer_address: str | None = None
    cipher_suite: str | None = None
    protocol_version: str | None = None
    key_fingerprint: str | None = None
    established_at: str | None = None


@dataclass
class OperationRequest:
    """Protected operation request payload (§12)."""

    resource: str
    action: str
    request_id: str
    grant_id: str
    params: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "action": self.action,
            "request_id": self.request_id,
            "grant_id": self.grant_id,
            "params": dict(self.params),
            "timestamp": self.timestamp,
        }


@dataclass
class OperationResponse:
    """Protected operation response payload (§12)."""

    request_id: str
    decision: str  # allowed | denied | failed
    reason_code: str
    result_data: dict[str, Any] | None = None
    audit_seq: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OperationResponse:
        if not isinstance(data, dict):
            raise ValueError("Operation response must be a JSON object.")
        decision = str(data.get("decision", "failed")).lower()
        if decision not in {"allowed", "denied", "failed"}:
            raise ValueError(f"Invalid decision value: {decision}")
        req_id = data.get("request_id")
        reason = data.get("reason_code")
        if not req_id or not reason:
            raise ValueError("Operation response missing request_id or reason_code.")
        return cls(
            request_id=str(req_id),
            decision=decision,
            reason_code=str(reason),
            result_data=data.get("result_data"),
            audit_seq=data.get("audit_seq"),
        )
